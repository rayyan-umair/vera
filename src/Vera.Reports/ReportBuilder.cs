using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Vera.Core;
using Vera.Engine;
using Vera.Engine.Rules;

namespace Vera.Reports;

public sealed class ReportInput
{
    public required FindingRegister Register { get; init; }
    public required IReadOnlyList<ScanData> Scans { get; init; }
    public IReadOnlyList<ClassificationTag> Tags { get; init; } = Array.Empty<ClassificationTag>();
    public IReadOnlyList<ReviewDecision> Reviews { get; init; } = Array.Empty<ReviewDecision>();
    public IReadOnlyDictionary<string, List<DiffItem>> Changes { get; init; } = new Dictionary<string, List<DiffItem>>();
    public string Organisation { get; init; } = "";
    public DateTimeOffset Now { get; init; } = DateTimeOffset.UtcNow;
}

/// <summary>Builds VERA's human reports (HTML, print-ready) and data exports (CSV, JSON), and seals them into an evidence pack.</summary>
public static class ReportBuilder
{
    public const string Mark = "<svg viewBox='0 0 24 24' aria-hidden='true'><path d='M14 2.5 H5.5 A3 3 0 0 0 2.5 5.5 V18.5 A3 3 0 0 0 5.5 21.5 H18.5 A3 3 0 0 0 21.5 18.5 V10' fill='none' stroke='currentColor' stroke-width='1.6' stroke-linecap='round'/><path d='M6.5 12 L10.5 16.5 L21.5 3.5' fill='none' stroke='#12805C' stroke-width='2.2' stroke-linecap='square'/></svg>";

    private static string Css()
    {
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("report.css")!;
        return new StreamReader(s).ReadToEnd();
    }

    private static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

    private static string Page(string title, string kicker, string body, ReportInput r) => $$"""
        <!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{{H(title)}} · VERA</title><style>{{Css()}}</style></head><body>
        <header class="mast"><div class="mark">{{Mark}}VERA</div><div class="meta">{{H(kicker)}}<br>{{r.Now:yyyy-MM-dd HH:mm}} UTC</div></header>
        {{body}}
        <footer><span>VERA {{typeof(ReportBuilder).Assembly.GetName().Version?.ToString(3)}} · Verified Entitlement Review &amp; Assurance</span><span>{{H(string.Join(" · ", r.Scans.Select(s => s.Host.Name + " " + s.Scan.Finished.ToString("yyyy-MM-dd"))))}}</span></footer>
        </body></html>
        """;

    private sealed record Row(Finding F, FindingInstance? I, ScanData? Scan);

    private static List<Row> Rows(ReportInput r) =>
        r.Register.Findings.Select(f => new Row(f, r.Register.Latest(f.Id), r.Scans.FirstOrDefault(s => s.Host.Id == f.HostId)))
                           .OrderByDescending(x => x.I?.Score ?? 0).ThenBy(x => FindingRegister.IdNumber(x.F.Id)).ToList();

    private static bool IsOpen(Finding f) => FindingRegister.IsOpen(f);

    public static string ExecutiveSummary(ReportInput r)
    {
        var rows = Rows(r);
        var open = rows.Where(x => IsOpen(x.F)).ToList();
        int Count(Rating rt) => open.Count(x => x.I?.Rating == rt);
        var verified = rows.Count(x => r.Register.WasVerified(x.F));
        var sb = new StringBuilder();
        sb.Append($"<h1>Access assurance summary</h1><p class='lead'>{H(r.Organisation.Length > 0 ? r.Organisation + ": " : "")}{r.Scans.Count} host{(r.Scans.Count == 1 ? "" : "s")} scanned " +
                  $"({H(string.Join(", ", r.Scans.Select(s => $"{s.Host.Name}, {s.Platform}")))}). {open.Count} findings are open; {verified} have been verified fixed by re-scan.</p>");
        sb.Append("<div class='kpis'>");
        sb.Append($"<div class='kpi critical'><div class='n'>{Count(Rating.Critical)}</div><div class='l'>Critical</div></div>");
        sb.Append($"<div class='kpi high'><div class='n'>{Count(Rating.High)}</div><div class='l'>High</div></div>");
        sb.Append($"<div class='kpi medium'><div class='n'>{Count(Rating.Medium)}</div><div class='l'>Medium</div></div>");
        sb.Append($"<div class='kpi low'><div class='n'>{Count(Rating.Low)}</div><div class='l'>Low</div></div>");
        sb.Append($"<div class='kpi proof'><div class='n'>{verified}</div><div class='l'>Verified fixed</div></div></div>");

        sb.Append("<h2>Scope</h2><table><tr><th>Host</th><th>Platform</th><th>Scanned</th><th>Objects</th><th>As</th><th>Unreadable</th><th>Snapshot hash</th></tr>");
        foreach (var s in r.Scans)
            sb.Append($"<tr><td>{H(s.Host.Name)}</td><td>{s.Platform} · {H(s.Host.OsVersion)}</td><td class='mono'>{s.Scan.Finished:yyyy-MM-dd HH:mm}</td><td>{s.Objects.Count(o => !o.IsAncestor):N0}</td><td class='mono'>{H(s.Scan.RanAs)}</td><td>{s.Errors.Count:N0}</td><td class='mono'>{s.Scan.Hash?[..16]}…</td></tr>");
        sb.Append("</table>");

        sb.Append("<h2>Top risks</h2><table><tr><th>ID</th><th>Rating</th><th>Finding</th><th>Status</th><th>Owner</th></tr>");
        foreach (var x in open.Take(10))
            sb.Append($"<tr><td class='mono'>{x.F.Id}</td><td><span class='rating {x.I?.Rating}'>{x.I?.Rating} {x.I?.Score}</span></td><td>{H(x.F.Title)}<div class='note'>{H(RuleEngine.Get(x.F.RuleId)?.Name ?? "Access review")} · {H(x.Scan?.Host.Name)}</div></td><td class='status'>{Status(x.F.Status)}</td><td>{H(x.F.Owner ?? "—")}</td></tr>");
        sb.Append("</table>");

        if (r.Changes.Count > 0)
        {
            sb.Append("<h2>Change since the previous scan</h2><table><tr><th>Host</th><th>Added</th><th>Removed</th><th>Permission or owner changes</th><th>Hidden items appeared</th></tr>");
            foreach (var (host, items) in r.Changes)
                sb.Append($"<tr><td>{H(host)}</td><td>{items.Count(i => i.Kind == DiffKind.Added)}</td><td>{items.Count(i => i.Kind == DiffKind.Removed)}</td><td>{items.Count(i => i.Kind is DiffKind.PermissionsChanged or DiffKind.OwnerChanged or DiffKind.ModeChanged)}</td><td>{items.Count(i => i.Kind == DiffKind.HiddenAppeared)}</td></tr>");
            sb.Append("</table>");
        }
        sb.Append("<p class='note'>Ratings are Impact × Likelihood (ISO 27005 style): impact from the data classification, likelihood from the rule, +1 when reachable over an open share. A finding is marked Verified only when a re-scan re-read the target and the condition was gone.</p>");
        return Page("Executive summary", "Executive summary", sb.ToString(), r);
    }

    private static string Status(FindingStatus s) => s switch
    {
        FindingStatus.RemediationPlanned => "Remediation planned",
        FindingStatus.RiskAccepted => "Risk accepted",
        FindingStatus.VerificationFailed => "Verification failed",
        FindingStatus.Verified => "<span class='stamp'>Verified</span>",
        _ => s.ToString()
    };

    public static string FindingsReport(ReportInput r)
    {
        var sb = new StringBuilder("<h1>Findings report</h1><p class='lead'>Every finding with its evidence, rating, control mapping, recommendation and status history.</p>");
        foreach (var x in Rows(r))
        {
            var rule = RuleEngine.Get(x.F.RuleId);
            sb.Append("<div class='finding'>");
            sb.Append($"<div class='top'><span class='id'>{x.F.Id} · {x.F.RuleId} {H(rule?.Name ?? "Access review")} · {H(x.Scan?.Host.Name)}</span><span>{(x.I is null ? "" : $"<span class='rating {x.I.Rating}'>{x.I.Rating} {x.I.Score}</span>")} &nbsp;<span class='status'>{Status(x.F.Status)}</span></span></div>");
            sb.Append($"<div class='title'>{H(x.F.Title)}</div>");
            sb.Append("<dl class='ev'>");
            sb.Append($"<dt>Target</dt><dd>{H(x.F.TargetKey)}</dd>");
            if (x.I is not null)
            {
                sb.Append($"<dt>Score</dt><dd>impact {x.I.Impact} ({x.I.Classification}) × likelihood {x.I.Likelihood} = {x.I.Score}</dd>");
                if (x.I.AffectedCount > 1) sb.Append($"<dt>Affected scope</dt><dd>{x.I.AffectedCount:N0} objects</dd>");
                foreach (var (k, v) in Json.Read<Dictionary<string, string>>(x.I.EvidenceJson)) sb.Append($"<dt>{H(k)}</dt><dd>{H(v)}</dd>");
            }
            if (rule is not null) sb.Append($"<dt>Controls</dt><dd>{H(rule.Controls)}</dd><dt>Why it matters</dt><dd style='font-family:var(--sans)'>{H(rule.Rationale)}</dd>");
            if (x.F.Owner is not null) sb.Append($"<dt>Owner · due</dt><dd>{H(x.F.Owner)} · {x.F.DueDate:yyyy-MM-dd}</dd>");
            sb.Append("</dl>");
            if (x.I is not null)
            {
                sb.Append($"<h3>Recommendation</h3><p>{H(x.I.Recommendation)}</p>");
                if (x.I.Remediation is not null) sb.Append($"<pre class='fix'>{H(x.I.Remediation)}</pre><p class='note'>Generated for copying. VERA never runs it.</p>");
            }
            sb.Append("<h3>History</h3><table>");
            foreach (var e in r.Register.Events.Where(e => e.FindingId == x.F.Id))
                sb.Append($"<tr><td class='mono' style='width:150px'>{e.Time:yyyy-MM-dd HH:mm}</td><td style='width:160px'>{H(e.Actor)}</td><td>{(e.From is null ? "" : Status(e.From.Value) + " → ")}{Status(e.To)}<div class='note'>{H(e.Note)}</div></td></tr>");
            sb.Append("</table></div>");
        }
        return Page("Findings report", "Findings report", sb.ToString(), r);
    }

    public static string ControlCoverage(ReportInput r)
    {
        var map = new SortedDictionary<string, (int total, int open, SortedSet<string> rules)>(StringComparer.Ordinal);
        foreach (var rule in RuleEngine.All)
            foreach (var c in Controls(rule.Controls))
                if (!map.ContainsKey(c)) map[c] = (0, 0, new SortedSet<string>());
        foreach (var f in r.Register.Findings)
        {
            var rule = RuleEngine.Get(f.RuleId);
            if (rule is null) continue;
            foreach (var c in Controls(rule.Controls))
            {
                var e = map[c];
                e.rules.Add(rule.Id);
                map[c] = (e.total + 1, e.open + (IsOpen(f) ? 1 : 0), e.rules);
            }
        }
        var sb = new StringBuilder("<h1>Control coverage</h1><p class='lead'>Each mapped control with the rules that test it and the findings raised against it. Mappings live in config/control-mappings.json.</p>");
        sb.Append("<table><tr><th>Control</th><th>Rules</th><th>Findings</th><th>Open</th><th style='width:180px'>Resolved</th></tr>");
        foreach (var (c, (total, open, _)) in map)
        {
            var rules = RuleEngine.All.Where(x => Controls(x.Controls).Contains(c)).Select(x => x.Id);
            var pct = total == 0 ? 0 : (int)Math.Floor(100.0 * (total - open) / total);   // rounded down: 100% means all of them
            var bar = total == 0 ? "<span class='note'>No findings raised</span>" : $"<div class='bar'><i style='width:{pct}%'></i></div><span class='note'>{pct}%</span>";
            sb.Append($"<tr><td>{H(c)}</td><td class='mono'>{string.Join(" ", rules)}</td><td>{total}</td><td>{open}</td><td>{bar}</td></tr>");
        }
        sb.Append("</table>");
        return Page("Control coverage", "Control coverage", sb.ToString(), r);
    }

    public static IEnumerable<string> Controls(string s)
    {
        foreach (var part in s.Split('·', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var words = part.Split(' ', 2);
            if (words.Length < 2) continue;
            foreach (var id in words[1].Split(',', StringSplitOptions.TrimEntries)) yield return $"{words[0]} {id}";
        }
    }

    public static string AccessReviewRecord(ReportInput r)
    {
        var sb = new StringBuilder("<h1>Access review record</h1><p class='lead'>Decisions made by data owners on who keeps access to Confidential and Restricted folders.</p>");
        foreach (var g in r.Reviews.GroupBy(x => (x.HostId, x.Path)))
        {
            var scan = r.Scans.FirstOrDefault(s => s.Host.Id == g.Key.HostId);
            sb.Append($"<h2>{H(g.Key.Path)}</h2><p class='note'>{H(scan?.Host.Name)} · reviewed by {H(string.Join(", ", g.Select(x => x.Reviewer).Distinct()))} on {g.Max(x => x.DecidedOn):yyyy-MM-dd}</p>");
            sb.Append("<table><tr><th>Principal</th><th>Decision</th><th>Comment</th><th>Scan</th></tr>");
            foreach (var d in g.OrderBy(x => x.Decision))
                sb.Append($"<tr><td>{H(scan?.NameOf(d.PrincipalId) ?? d.PrincipalId)}</td><td>{d.Decision}</td><td>{H(d.Comment)}</td><td class='mono'>{H(d.ScanId)}</td></tr>");
            sb.Append("</table>");
        }
        if (r.Reviews.Count == 0) sb.Append("<p>No access reviews recorded yet.</p>");
        return Page("Access review record", "Access review record", sb.ToString(), r);
    }

    public static string ScanErrors(ReportInput r)
    {
        var sb = new StringBuilder("<h1>Scan errors</h1><p class='lead'>Everything VERA could not read. A finding whose target sits here is never marked Verified.</p>");
        foreach (var s in r.Scans)
        {
            sb.Append($"<h2>{H(s.Host.Name)}</h2><table><tr><th>Path</th><th>Operation</th><th>Error</th></tr>");
            foreach (var e in s.Errors.Take(500)) sb.Append($"<tr><td class='mono'>{H(e.Path)}</td><td>{H(e.Operation)}</td><td>{H(e.Message)} ({e.Code})</td></tr>");
            if (s.Errors.Count > 500) sb.Append($"<tr><td colspan='3' class='note'>… and {s.Errors.Count - 500:N0} more in errors.csv</td></tr>");
            sb.Append("</table>");
        }
        return Page("Scan errors", "Scan errors", sb.ToString(), r);
    }

    // ───── data exports ─────
    private static string Csv(IEnumerable<string[]> rows) =>
        string.Join("\r\n", rows.Select(r => string.Join(",", r.Select(Safe).Select(c => c.Contains(',') || c.Contains('"') || c.Contains('\n') ? "\"" + c.Replace("\"", "\"\"") + "\"" : c)))) + "\r\n";

    /// <summary>File and account names come from the scanned system: one that starts like a formula must not run in a spreadsheet.</summary>
    private static string Safe(string c) => c.Length > 1 && c[0] is '=' or '+' or '-' or '@' or '\t' or '\r' && !double.TryParse(c, out _) ? "'" + c : c;

    public static string FindingsCsv(ReportInput r) => Csv(
        new[] { new[] { "id", "host", "rule", "rule_name", "title", "target", "status", "rating", "score", "impact", "likelihood", "classification", "affected", "owner", "due", "controls", "created" } }
        .Concat(Rows(r).Select(x => new[]
        {
            x.F.Id, x.Scan?.Host.Name ?? x.F.HostId, x.F.RuleId, RuleEngine.Get(x.F.RuleId)?.Name ?? "Access review", x.F.Title, x.F.TargetKey, x.F.Status.ToString(),
            x.I?.Rating.ToString() ?? "", x.I?.Score.ToString() ?? "", x.I?.Impact.ToString() ?? "", x.I?.Likelihood.ToString() ?? "", x.I?.Classification.ToString() ?? "",
            x.I?.AffectedCount.ToString() ?? "", x.F.Owner ?? "", x.F.DueDate?.ToString("yyyy-MM-dd") ?? "", RuleEngine.Get(x.F.RuleId)?.Controls ?? "", x.F.Created.ToString("O")
        })));

    public static string EventsCsv(ReportInput r) => Csv(
        new[] { new[] { "finding", "time", "actor", "from", "to", "note" } }
        .Concat(r.Register.Events.Select(e => new[] { e.FindingId, e.Time.ToString("O"), e.Actor, e.From?.ToString() ?? "", e.To.ToString(), e.Note ?? "" })));

    public static string ErrorsCsv(ReportInput r) => Csv(
        new[] { new[] { "host", "path", "operation", "code", "message" } }
        .Concat(r.Scans.SelectMany(s => s.Errors.Select(e => new[] { s.Host.Name, e.Path, e.Operation, e.Code.ToString(), e.Message }))));

    public static string FindingsJson(ReportInput r) => Json.Write(Rows(r).Select(x => new
    {
        x.F.Id, Host = x.Scan?.Host.Name, x.F.RuleId, Rule = RuleEngine.Get(x.F.RuleId)?.Name, x.F.Title, x.F.TargetType, x.F.TargetKey, x.F.Status,
        x.I?.Rating, x.I?.Score, x.I?.Impact, x.I?.Likelihood, x.I?.Classification, x.I?.AffectedCount, x.F.Owner, x.F.DueDate,
        Evidence = x.I is null ? null : Json.Read<Dictionary<string, string>>(x.I.EvidenceJson), x.I?.Recommendation, x.I?.Remediation,
        Controls = RuleEngine.Get(x.F.RuleId)?.Controls, History = r.Register.Events.Where(e => e.FindingId == x.F.Id)
    }));

    /// <summary>
    /// Writes every report and export into <paramref name="dir"/>, copies the scan bundles, and seals the folder with
    /// SHA256SUMS (and an ECDSA P-256 signature when a key is given). Returns the list of files.
    /// </summary>
    public static List<string> EvidencePack(ReportInput r, string dir, IEnumerable<string> bundlePaths, ECDsa? signer = null)
    {
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(Path.Combine(dir, "reports"));
        Directory.CreateDirectory(Path.Combine(dir, "data"));
        Directory.CreateDirectory(Path.Combine(dir, "bundles"));
        void W(string rel, string text) => File.WriteAllText(Path.Combine(dir, rel), text, new UTF8Encoding(false));
        W("reports/executive-summary.html", ExecutiveSummary(r));
        W("reports/findings-report.html", FindingsReport(r));
        W("reports/control-coverage.html", ControlCoverage(r));
        W("reports/access-review-record.html", AccessReviewRecord(r));
        W("reports/scan-errors.html", ScanErrors(r));
        W("data/findings.csv", FindingsCsv(r));
        W("data/findings.json", FindingsJson(r));
        W("data/finding-events.csv", EventsCsv(r));
        W("data/scan-errors.csv", ErrorsCsv(r));
        // a signature left from an earlier pack in this folder would not match the new contents
        foreach (var old in new[] { "SHA256SUMS", "SHA256SUMS.sig", "signer.pub.pem" }) File.Delete(Path.Combine(dir, old));
        foreach (var b in bundlePaths.Where(File.Exists)) File.Copy(b, Path.Combine(dir, "bundles", Path.GetFileName(b)), true);
        W("manifest.json", Json.Write(new
        {
            Tool = "VERA", Version = typeof(ReportBuilder).Assembly.GetName().Version?.ToString(3), Created = r.Now,
            Hosts = r.Scans.Select(s => new { s.Host.Name, s.Host.Id, s.Platform, Scan = s.Scan.Id, s.Scan.Finished, s.Scan.Hash, s.Scan.RanAs }),
            Findings = r.Register.Findings.Count,
            Integrity = signer is null
                ? "SHA256SUMS detects accidental change. It does not prove who produced the pack: anyone can recompute it."
                : "SHA256SUMS detects accidental change; SHA256SUMS.sig (ECDSA P-256) proves the pack was sealed by the holder of the signing key and not altered since."
        }));
        var files = Directory.GetFiles(dir, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(dir, f).Replace('\\', '/')).Where(f => f is not ("SHA256SUMS" or "SHA256SUMS.sig" or "signer.pub.pem")).Order(StringComparer.Ordinal).ToList();
        var sums = new StringBuilder();
        foreach (var f in files) { using var fs = File.OpenRead(Path.Combine(dir, f)); sums.Append(Hashing.Sha256Hex(fs)).Append("  ").Append(f).Append('\n'); }
        File.WriteAllText(Path.Combine(dir, "SHA256SUMS"), sums.ToString());
        if (signer is not null)
        {
            File.WriteAllBytes(Path.Combine(dir, "SHA256SUMS.sig"), signer.SignData(Encoding.UTF8.GetBytes(sums.ToString()), HashAlgorithmName.SHA256));
            File.WriteAllText(Path.Combine(dir, "signer.pub.pem"), signer.ExportSubjectPublicKeyInfoPem());
        }
        return files.Append("SHA256SUMS").ToList();
    }

    /// <summary>Re-checks an evidence pack folder: every file against SHA256SUMS, and the signature when present.</summary>
    public static (bool ok, List<string> problems) VerifyPack(string dir, string? trustedKeyPem = null)
    {
        var problems = new List<string>();
        var sumsPath = Path.Combine(dir, "SHA256SUMS");
        if (!File.Exists(sumsPath)) return (false, new() { "SHA256SUMS missing" });
        var sums = File.ReadAllText(sumsPath);
        var listed = new HashSet<string>(StringComparer.Ordinal) { "SHA256SUMS", "SHA256SUMS.sig", "signer.pub.pem" };
        foreach (var line in sums.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var p = line.Split("  ", 2);
            if (p.Length != 2 || Path.IsPathRooted(p[1]) || p[1].Split('/').Contains("..")) { problems.Add("SHA256SUMS has a malformed line"); continue; }
            listed.Add(p[1]);
            var f = Path.Combine(dir, p[1]);
            if (!File.Exists(f)) { problems.Add($"{p[1]} missing"); continue; }
            using var fs = File.OpenRead(f);
            if (Hashing.Sha256Hex(fs) != p[0]) problems.Add($"{p[1]} changed");
        }
        foreach (var extra in Directory.GetFiles(dir, "*", SearchOption.AllDirectories).Select(x => Path.GetRelativePath(dir, x).Replace('\\', '/'))
                     .Where(x => !listed.Contains(x) && Path.GetFileName(x) is not (".DS_Store" or "Thumbs.db" or "desktop.ini")).Order(StringComparer.Ordinal))
            problems.Add($"{extra} is not part of the sealed pack");
        var sig = Path.Combine(dir, "SHA256SUMS.sig");
        if (!File.Exists(sig)) { if (trustedKeyPem is not null) problems.Add("not signed, so the given key proves nothing about it"); }
        else if (trustedKeyPem is null && !File.Exists(Path.Combine(dir, "signer.pub.pem"))) problems.Add("signature present but no public key");
        else
        {
            using var ec = ECDsa.Create();
            ec.ImportFromPem(trustedKeyPem ?? File.ReadAllText(Path.Combine(dir, "signer.pub.pem")));
            if (!ec.VerifyData(Encoding.UTF8.GetBytes(sums), File.ReadAllBytes(sig), HashAlgorithmName.SHA256)) problems.Add("signature does not verify");
        }
        return (problems.Count == 0, problems);
    }
}
