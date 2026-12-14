using Vera.Core;
using Vera.Data;
using Vera.Engine;
using Vera.Engine.Access;
using Vera.Engine.Rules;
using Vera.Lab;

namespace Vera.Cli;

/// <summary>
/// Lab helpers: import the Windows lab fixture, record a whole-folder review, and export everything the
/// demo page shows into one JSON file. Every number in the export comes from the database and the engine.
/// </summary>
public static class LabCommands
{
    public static int ImportWindowsFixture(Args a, VeraStore s)
    {
        var pass = a.Int("pass") ?? 1;
        var d = WindowsLab.Build(pass);
        s.SaveScan(d);
        if (pass == 1) foreach (var t in WindowsLab.Tags(d.Scan.Finished)) s.Classify(t);
        Ui.Done($"Imported the Windows lab fixture, pass {pass} ({d.Objects.Count(o => !o.IsAncestor)} objects). Synthetic: run lab/windows/seed-lab.ps1 on a real VM for live data.");
        return 0;
    }

    public static int ReviewAll(Args a, VeraStore s, ScanData d, string path, ReviewChoice choice)
    {
        var view = new AccessService(d).ObjectView(path);
        foreach (var p in view)
            s.AddReview(new ReviewDecision
            {
                Id = Guid.NewGuid().ToString("N")[..12], HostId = d.Host.Id, ScanId = d.Scan.Id, Path = path, PrincipalId = p.PrincipalId, Decision = choice,
                Comment = a.Get("comment"), Reviewer = a.Get("reviewer") ?? Environment.UserName, DecidedOn = a.Date("now") ?? DateTimeOffset.UtcNow
            });
        Ui.Done($"Recorded {choice} for {view.Count} principal(s) on {path}");
        return 0;
    }

    public static int Export(Args a, VeraStore s, Func<string, RulesConfig> cfg)
    {
        var outPath = a.Get("out") ?? "demo-data.json";
        var reg = s.LoadRegister();
        var hosts = s.Hosts();
        var scans = s.Scans();
        var result = new Dictionary<string, object?>
        {
            ["generated"] = DateTimeOffset.UtcNow,
            ["version"] = typeof(Program).Assembly.GetName().Version?.ToString(3),
            ["sqlite"] = VeraStore.SqliteVersion,
            ["rules"] = RuleEngine.All.Select(r => new { r.Id, r.Name, Platforms = r.Platforms.Select(p => p.ToString()), Likelihood = r.BaseLikelihood, r.Controls, r.Rationale }),
        };
        var hostOut = new List<object>();
        foreach (var h in hosts)
        {
            var hs = scans.Where(x => x.HostId == h.Id).ToList();
            var latest = s.LoadScan(hs.Last().Id);
            var first = s.LoadScan(hs.First().Id);
            var tags = s.Classifications(h.Id);
            var cls = new ClassificationResolver(tags, h.Id, h.Platform);
            var cfgx = cfg(h.Platform.ToString());
            var access = new AccessService(latest);

            // explorer: the lab tree
            bool InLab(FsObject o) => h.Platform == Platform.Windows
                ? !o.IsAncestor || o.Path is @"C:\" or @"C:\Users"
                : LabPaths.Any(p => PathUtil.IsUnderOrEqual(o.Path, p, Platform.Linux)) || LabParents.Contains(o.Path);
            var tree = latest.Objects.Where(InLab).OrderBy(o => o.Path, StringComparer.Ordinal).Select(o =>
            {
                var set = latest.SetOf(o);
                return new
                {
                    o.Path, Parent = o.ParentPath, Type = o.Type.ToString().ToLowerInvariant(), o.Size, Modified = Time.FromUnix(o.Mtime),
                    Hidden = o.IsHidden, Exec = o.Exec == ExecFormat.None ? null : o.Exec.ToString().ToUpperInvariant(), Caps = o.Capabilities,
                    Attrs = (o.Attributes & ~(ObjAttr.Hidden | ObjAttr.Ancestor)) == 0 ? null : (o.Attributes & ~(ObjAttr.Hidden | ObjAttr.Ancestor)).ToString(),
                    Owner = latest.NameOf(set.OwnerId), Group = h.Platform == Platform.Linux ? latest.NameOf(set.GroupId) : null,
                    Mode = h.Platform == Platform.Linux ? Modes.ToString(set.Mode, o.Type, set.HasExtendedAcl) : null,
                    Protected = h.Platform == Platform.Windows ? set.Protected : (bool?)null,
                    Entries = set.Entries.Select(e => h.Platform == Platform.Linux
                        ? new { Who = PosixAccess.Describe(latest, e), Kind = e.Kind.ToString(), Rights = Modes.Rwx(e.Bits), Inherited = false, Flags = "" }
                        : new { Who = latest.NameOf(e.PrincipalId), Kind = e.Kind.ToString(), Rights = FileRights.Describe(e.Bits), Inherited = e.IsInherited, Flags = R01BroadWrite.Flags(e.Flags) }),
                    Defaults = set.DefaultEntries.Select(e => PosixAccess.Describe(latest, e)),
                    Sacl = set.HasSacl, set.Raw,
                    Classification = cls.Of(o.Path).ToString(), Tagged = cls.IsExplicit(o.Path),
                    Streams = latest.Streams.Where(x => x.Path == o.Path).Select(x => new { x.Name, x.Size, Exec = x.Exec.ToString() })
                };
            }).ToList();

            // effective access, precomputed for the demo's account and folder pickers
            var accts = h.Platform == Platform.Linux ? new[] { "john", "sarah", "oldtemp", "contractor1", "amir" } : new[] { "John", "Sarah", "Old-Temp", "Contractor1", "it-amir" };
            var paths = h.Platform == Platform.Linux
                ? new[] { "/srv/finance/payroll", "/srv/finance/payroll/salaries-2026.csv", "/srv/hr", "/srv/hr/grievances.docx", "/srv/board", "/srv/shared", "/srv/finance/budget", "/opt/tools/bin", "/home/sarah" }
                : new[] { @"C:\Lab\Finance\Payroll", @"C:\Lab\Finance\Payroll\salaries-2026.xlsx", @"C:\Lab\HR", @"C:\Lab\Board", @"C:\Lab\Shared", @"C:\Lab\Legal", @"C:\Lab\Finance\Budget", @"C:\Tools\bin" };
            var eff = new List<object>();
            foreach (var an in accts)
            {
                var p = latest.PrincipalByName(an);
                if (p is null) continue;
                foreach (var path in paths.Where(x => latest.Get(x) is not null))
                    foreach (var net in h.Platform == Platform.Windows ? new[] { false, true } : new[] { false })
                    {
                        var r = access.Evaluate(p.Id, path, net);
                        eff.Add(new { Account = an, Path = path, Mode = r.Mode, Rights = r.Rights.Values.Select(x => new { Right = x.Right.ToString(), x.Allowed, x.Reason, x.Chain, x.DecidingPath }), r.Notes });
                    }
            }
            var views = tags.Where(t => latest.Get(t.Path) is not null).Select(t => new { t.Path, Level = t.Level.ToString(), Principals = access.ObjectView(t.Path) }).ToList();

            // discovery
            var lib = DiscoveryEngine.LoadLibrary(Path.Combine(a.Get("config") ?? "config", "discovery-queries.json")).Where(q => q.RunsOn(h.Platform)).ToList();
            var eng = new DiscoveryEngine(latest, cls, cfgx);
            var engNew = hs.Count > 1 ? new DiscoveryEngine(latest, cls, cfgx, first) : null;
            var disc = lib.Select(q =>
            {
                var r = eng.Run(q, 400);
                var rows = r.Rows.Where(x => h.Platform == Platform.Windows || !x.Path.StartsWith("/home/claude")).ToList();
                return new { q.Id, q.Name, q.Finds, q.Why, q.Command, q.Source, Count = rows.Count, r.Scanned, Ms = Math.Round(r.Milliseconds, 1), Rows = rows.Take(60), New = engNew?.Run(q, 400).Rows.Count };
            }).ToList();

            // timeline
            var events = new List<TimelineEvent>();
            for (var i = 1; i < hs.Count; i++)
            {
                var b = s.LoadScan(hs[i - 1].Id); var c = s.LoadScan(hs[i].Id);
                events.AddRange(SnapshotDiff.ToTimeline(b, c, SnapshotDiff.Compare(b, c).Where(x => InLabPath(x.Path, h.Platform))));
            }
            // log sources: only what happened since this host's first scan in the database (older lab-building noise is left out)
            var since = first.Scan.Started;
            foreach (var sc in hs) events.AddRange(s.LoadScan(sc.Id).Events.Where(e => e.Time >= since));
            foreach (var p in new[] { "/srv/hr/grievances.docx", "/srv/board/acquisition-shortlist.xlsx", @"C:\Lab\HR\grievances.docx" })
                if (latest.Get(p) is { } o) events.AddRange(SnapshotDiff.Timestamps(latest, o));
            var timeline = events.GroupBy(e => (e.Time, e.Source, e.EventType, e.Path, e.Detail)).Select(g => g.First()).OrderBy(e => e.Time)
                                 .Select(e => new { e.Time, Source = e.Source.ToString(), Confidence = e.Confidence.ToString(), e.EventType, e.Path, e.Account, e.Detail });

            var diff = hs.Count > 1 ? SnapshotDiff.Compare(first, latest).Where(x => InLabPath(x.Path, h.Platform)).ToList() : new();
            var au = latest.Host.Audit;
            var readiness = new List<object>();
            if (h.Platform == Platform.Linux)
            {
                readiness.Add(new { Check = "auditd installed", Ok = au.Installed, Detail = au.Installed ? "/usr/sbin/auditd present" : "not installed" });
                readiness.Add(new { Check = "auditd running", Ok = au.Enabled, Detail = au.Enabled ? "process found" : "no auditd process" });
                readiness.Add(new { Check = "Audit log space ≥ 192 MB", Ok = au.LogCapacityBytes >= 192L << 20, Detail = $"{au.LogCapacityBytes >> 20} MB (max_log_file × num_logs)" });
                readiness.Add(new { Check = "journald keeps logs on disk", Ok = au.JournalPersistent, Detail = au.JournalPersistent ? "Storage=persistent" : "Storage=volatile" });
            }
            else
            {
                readiness.Add(new { Check = "File System auditing records Success", Ok = au.Enabled, Detail = au.Enabled ? "auditpol: Success" : "auditpol: No Auditing" });
                readiness.Add(new { Check = "Security log ≥ 192 MB", Ok = au.LogCapacityBytes >= 192L << 20, Detail = $"{au.LogCapacityBytes >> 20} MB" });
            }
            foreach (var t in tags.Where(t => t.Level >= Classification.Confidential))
            {
                var o = latest.Get(t.Path);
                var ok = h.Platform == Platform.Linux ? au.Watches.Any(w => PathUtil.IsUnderOrEqual(t.Path, w.Path, Platform.Linux) && w.Perms.Contains('w')) : o is not null && latest.SetOf(o).HasSacl;
                readiness.Add(new { Check = $"{t.Level} {t.Path} is audited", Ok = ok, Detail = ok ? (h.Platform == Platform.Linux ? "auditd watch -p wa" : "SACL: Write, Delete, Change permissions") : "no audit rule" });
            }

            var ask = AskExport(a, s, reg, h, hs, latest, cls, cfgx, tree.Select(t => t.Path).ToList());
            hostOut.Add(new
            {
                h.Id, h.Name, Platform = h.Platform.ToString(), h.OsVersion, h.Kernel, h.Distro, Fixture = h.Platform == Platform.Windows,
                Scans = hs.Select(x => new { x.Id, x.Finished, x.Objects, x.Errors, x.Label, x.Hash }),
                Latest = new { latest.Scan.Id, latest.Scan.RanAs, latest.Scan.Elevated, latest.Scan.Roots, Sets = latest.Sets.Count, Principals = latest.Principals.Count, Duration = (latest.Scan.Finished - latest.Scan.Started).TotalSeconds },
                Tags = tags.Select(t => new { t.Path, Level = t.Level.ToString() }),
                Tree = tree, Access = eff, Views = views, Ask = ask, Discovery = disc, Timeline = timeline,
                Diff = diff.Select(x => new { x.Path, Kind = x.Kind.ToString(), x.Before, x.After, x.Detail }), Readiness = readiness,
                Errors = latest.Errors.Where(e => h.Platform == Platform.Windows || !e.Path.StartsWith("/home/claude")).Take(50),
                Sudo = latest.SudoRules.Where(r => r.SourceFile.Contains("sudoers.d/5") || r.SourceFile.Contains("sudoers.d/6") || r.Who.StartsWith('%')).Select(r => new { r.Key, r.Text, r.NoPasswd }),
                Keys = latest.SshKeys.Select(k => new { Account = latest.NameOf(k.AccountId), k.File, k.KeyType, k.Fingerprint, k.Comment, Mode = Convert.ToString(k.FileMode & 0x1FF, 8) })
            });
        }
        result["hosts"] = hostOut;
        result["findings"] = reg.Findings.Select(f =>
        {
            var i = reg.Latest(f.Id);
            var rule = RuleEngine.Get(f.RuleId);
            return new
            {
                f.Id, f.HostId, f.RuleId, RuleName = rule?.Name ?? "Access review", Controls = rule?.Controls, Rationale = rule?.Rationale, f.Title,
                TargetType = f.TargetType.ToString(), f.TargetKey, Status = f.Status.ToString(), f.Owner, f.DueDate, f.Created, f.Source,
                Rating = i?.Rating.ToString(), i?.Score, i?.Impact, i?.Likelihood, Classification = i?.Classification.ToString(), Affected = i?.AffectedCount,
                Evidence = i is null ? null : Json.Read<Dictionary<string, string>>(i.EvidenceJson), i?.Recommendation, i?.Remediation, f.LastNote,
                Acceptance = reg.Acceptances.FirstOrDefault(x => x.FindingId == f.Id),
                History = reg.Events.Where(e => e.FindingId == f.Id).Select(e => new { e.Time, e.Actor, From = e.From?.ToString(), To = e.To.ToString(), e.Note })
            };
        });
        result["reviews"] = s.Reviews().Select(r => new { r.HostId, r.Path, Principal = r.PrincipalId.StartsWith("sshkey:") ? "SSH key " + r.PrincipalId[7..27] + "…" : hosts.Select(h => s.LoadScan(s.LatestScan(h.Id)!)).FirstOrDefault(x => x.Host.Id == r.HostId)?.NameOf(r.PrincipalId), Decision = r.Decision.ToString(), r.Comment, r.Reviewer, r.DecidedOn });
        foreach (var extra in a.All("attach"))
        {
            var (k, f) = (extra.Split('=', 2)[0], extra.Split('=', 2)[1]);
            result[k] = File.Exists(f) ? File.ReadAllText(f) : null;
        }
        File.WriteAllText(outPath, Json.Write(result, false));
        Ui.Done($"Demo data: {outPath} ({new FileInfo(outPath).Length / 1024:N0} KB)");
        return 0;
    }

    /// <summary>
    /// What the demo's ask bar needs: the names it can resolve, and the engine's own answers for every question those
    /// names can form. The page parses with a port of the same grammar and looks the answer up by intent key.
    /// </summary>
    private static object AskExport(Args a, VeraStore s, FindingRegister reg, HostInfo h, List<ScanSummary> hs, ScanData latest, ClassificationResolver cls, RulesConfig cfgx, List<string> treePaths)
    {
        var lib = DiscoveryEngine.LoadLibrary(Path.Combine(a.Get("config") ?? "config", "discovery-queries.json"));
        var prev = hs.Count > 1 ? s.LoadScan(hs[^2].Id) : null;
        var ctx = new AskContext { D = latest, Previous = prev, Register = reg, Cls = cls, Cfg = cfgx, Queries = lib };
        var d = latest;
        var win = d.Platform == Platform.Windows;
        bool Ordinary(Principal p) => p.Kind == PrincipalKind.User && p.Resolved && !p.Name.StartsWith("vt_") &&
            (win ? !p.Name.EndsWith("$") : p.Uid == 0 || (p.Uid is >= 1000 and not 65534));
        var taggedPaths = cls.Tags.Keys.Where(k => d.Get(k) is not null).ToList();
        var named = taggedPaths.Select(k => d.SetOf(d.Get(k)!)).SelectMany(st => st.Entries.Select(e => e.PrincipalId).Append(st.GroupId ?? "").Append(st.OwnerId ?? "")).ToHashSet();
        var inFindings = reg.Findings.Where(f => f.HostId == h.Id).Select(f => f.PrincipalId).Where(x => x is not null).ToHashSet();
        var sudoers = d.SudoRules.Where(r => !r.Who.StartsWith('%')).SelectMany(r => r.PrincipalIds).ToHashSet();
        // the lab's cast: accounts named on classified folders or in findings, members of those groups, root, sudoers
        var users = d.Principals.Where(Ordinary).Where(p => p.Uid == 0 || named.Contains(p.Id) || inFindings.Contains(p.Id) || sudoers.Contains(p.Id) || d.GroupsOf(p.Id).Any(named.Contains) || d.SshKeys.Any(k => k.AccountId == p.Id))
                     .GroupBy(p => p.Name).Select(g => g.First()).ToList();
        var groups = d.Principals.Where(p => p.Kind == PrincipalKind.Group && p.Resolved && !p.Name.StartsWith("vt_") && !p.Name.StartsWith("nixbld") &&
                                            (named.Contains(p.Id) || (win ? d.MembersOf(p.Id).Any(m => users.Any(u => u.Id == m)) : p.Gid is >= 1000 and < 60000))).ToList();

        var targets = reg.Findings.Where(f => f.HostId == h.Id).Select(f => f.TargetKey).ToHashSet();
        bool Repetitive(string p) => System.Text.RegularExpressions.Regex.IsMatch(p, @"team-(0[1-9][0-9]|00[4-9]|[1-9][0-9]{2})");
        var treeObjs = treePaths.Select(p => d.Get(p)).Where(o => o is not null && !o.IsAncestor && !Repetitive(o.Path)).Select(o => o!)
                        .Where(o => o.IsDir || cls.IsExplicit(o.Path) || targets.Contains(o.Path) || o.IsHidden || o.Exec != ExecFormat.None || cls.IsSensitive(o.Path)).ToList();
        bool CanTarget(FsObject o) => cls.IsExplicit(o.Path) || d.Shares.Any(x => x.LocalPath == o.Path) || targets.Contains(o.Path) || cls.IsSensitive(o.Path) ||
            (o.IsDir && o.Depth <= (win ? 3 : 2) && !o.Path.StartsWith("/usr") && o.Path != "/" && o.Path != @"C:");
        var canPaths = treeObjs.Where(CanTarget).Select(o => o.Path).ToList();
        var answers = new Dictionary<string, object>();
        void Put(AskIntent it, bool trimWhy = false)
        {
            if (answers.ContainsKey(it.Key)) return;
            var ans = Ask.Answer(ctx, it);
            if (trimWhy) ans.Blocks.RemoveAll(b => b.Title == "Why");
            foreach (var b in ans.Blocks.Where(b => b.Rows.Count > 30))
            {
                b.Note = (b.Note is null ? "" : b.Note + " ") + $"Showing 30 of {b.Rows.Count}; the app and CLI list them all.";
                b.Rows = b.Rows.Take(30).ToList();
            }
            answers[it.Key] = new { ans.Understood, ans.Verdict, ans.Headline, Rights = ans.Rights.Select(r => new { Right = r.Right.ToString(), r.Allowed, r.Reason, r.Chain, r.DecidingPath }), ans.Blocks, ans.FindingIds, ans.FollowUps, ans.Milliseconds };
        }
        var nets = win ? new[] { false, true } : new[] { false };
        foreach (var u in users)
            foreach (var p in canPaths)
                foreach (var net in nets) Put(new AskIntent { Kind = AskKind.Can, AccountId = u.Id, Path = p, Network = net }, trimWhy: true);
        foreach (var p in canPaths) foreach (var net in nets) Put(new AskIntent { Kind = AskKind.Can, Anyone = true, Path = p, Network = net }, trimWhy: true);
        foreach (var o in treeObjs) foreach (var net in nets) Put(new AskIntent { Kind = AskKind.WhoCan, Path = o.Path, Network = net });
        foreach (var o in treeObjs) Put(new AskIntent { Kind = AskKind.Path, Path = o.Path });
        foreach (var o in treeObjs.Where(o => o.IsDir)) Put(new AskIntent { Kind = AskKind.Changes, Path = o.Path });
        Put(new AskIntent { Kind = AskKind.Changes });
        foreach (var u in users) Put(new AskIntent { Kind = AskKind.WhatCan, AccountId = u.Id });
        Put(new AskIntent { Kind = AskKind.WhatCan, Anyone = true });
        foreach (var p in users.Concat(groups)) Put(new AskIntent { Kind = AskKind.Account, AccountId = p.Id });
        Put(new AskIntent { Kind = AskKind.Root });
        foreach (var r in new string?[] { null, "Critical", "High", "Medium", "Low" })
            foreach (var st in new[] { "open", "verified", "failed", "accepted", "planned" }) Put(new AskIntent { Kind = AskKind.Findings, Rating = r, Status = st });
        foreach (var f in reg.Findings.Where(f => f.HostId == h.Id)) Put(new AskIntent { Kind = AskKind.Finding, FindingId = f.Id });
        foreach (var q in lib.Where(q => q.RunsOn(d.Platform))) Put(new AskIntent { Kind = AskKind.Discover, QueryId = q.Id });

        return new
        {
            Accounts = d.Principals.Where(p => p.Resolved && !p.Name.StartsWith("vt_")).Select(p => new { p.Id, p.Name, Kind = p.Kind.ToString(), Ordinary = Ordinary(p), p.Uid }),
            Previous = prev?.Principals.Where(p => d.Principals.All(x => x.Name != p.Name)).Select(p => p.Name),
            PreviousFinished = prev?.Scan.Finished,
            Objects = treeObjs.Select(o => new { o.Path, Dir = o.IsDir, o.Depth, Tagged = cls.IsExplicit(o.Path), Sensitive = cls.IsSensitive(o.Path) }),
            Queries = lib.Where(q => q.RunsOn(d.Platform)).Select(q => new { q.Id, q.Name, q.Finds }),
            Examples = Ask.Examples(ctx),
            Answers = answers
        };
    }

    private static readonly string[] LabPaths = { "/srv", "/opt/tools", "/home/sarah", "/home/oldtemp", "/home/john", "/tmp/.cache-x", "/dev/shm/.k", "/usr/local/bin/backup-helper", "/usr/local/bin/py3", "/etc/sudoers.d", "/etc/vera-test.conf", "/root/.ssh" };
    private static readonly HashSet<string> LabParents = new() { "/", "/home", "/tmp", "/dev", "/dev/shm", "/opt", "/usr", "/usr/local", "/usr/local/bin", "/etc", "/root" };

    private static bool InLabPath(string p, Platform pl) => pl == Platform.Windows || LabPaths.Any(x => PathUtil.IsUnderOrEqual(p, x, Platform.Linux));
}
