using System.Diagnostics;
using System.Security.Cryptography;
using Vera.Bundle;
using Vera.Core;
using Vera.Data;
using Vera.Engine;
using Vera.Engine.Access;
using Vera.Engine.Rules;
using Vera.Reports;

namespace Vera.Cli;

public static class Program
{
    public static int Main(string[] argv)
    {
        // --version and -V are commands in all but spelling: answer them before option parsing swallows them
        if (argv.Length == 1 && argv[0] is "--version" or "-V") argv = new[] { "version" };
        // Scan databases, bundles and signing keys describe the whole server's security: on Linux every file VERA
        // creates is owner-only from the moment it exists (umask 077), not world-readable until someone notices.
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) Vera.Collect.Linux.Native.umask(0x3F);
        var a = new Args(argv);
        try
        {
            return a.Command switch
            {
                "collect" => Collect(a),
                "remote" => Remote(a),
                "import" => Import(a),
                "analyze" or "analyse" => Analyze(a),
                "scan" => Scan(a),
                "findings" => Findings(a),
                "finding" => FindingDetail(a),
                "plan" => Plan(a),
                "remediated" => Remediated(a),
                "close" => Close(a),
                "accept" => Accept(a),
                "access" => Access(a),
                "who" => Who(a),
                "classify" => Classify(a),
                "review" => Review(a),
                "ask" or "?" => AskCmd(a),
                "discover" => Discover(a),
                "diff" => Diff(a),
                "timeline" => TimelineCmd(a),
                "tail" => Tail(a),
                "readiness" => Readiness(a),
                "report" => Report(a),
                "verify" => Verify(a),
                "keygen" => Keygen(a),
                "rules" => Rules(a),
                "scans" => Scans(a),
                "lab" => Lab(a),
                "setup" => SetupCommands.Setup(a),
                "notify" => SetupCommands.Notify(a, Settings(a), SettingsPath(a)),
                "explain" => ExplainCmd(a),
                "run-scheduled" => RunScheduled(a),
                "version" or "--version" => Out($"VERA {typeof(Program).Assembly.GetName().Version?.ToString(3)} · SQLite {VeraStore.SqliteVersion}"),
                _ => Help()
            };
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or FileNotFoundException or HttpRequestException or SqliteException or LifecycleException or ArgumentException or KeyNotFoundException or InvalidOperationException or InvalidDataException or PlatformNotSupportedException)
        {
            Ui.Error(ex.Message);
            return 2;
        }
    }

    private static int Out(string s) { Console.WriteLine(s); return 0; }

    private static int Help()
    {
        Console.WriteLine($"""
            {Ui.Brand("VERA")} · Verified Entitlement Review & Assurance

              Collect
                vera collect [--root /] [--include /dev/shm] [--exclude GLOB] [--depth N] [--out FILE.vbundle] [--sign KEY.pem] [--label TEXT]
                vera remote --host user@server [--sudo] [--root /srv] [--out FILE.vbundle]
                vera import FILE.vbundle [--db vera.db]
                vera scan [collect options] [--db vera.db]          collect + import + analyse in one step

              Analyse and track
                vera analyze [--scan ID]                              run the rules and update the register
                vera findings [--status open|all] [--rating Critical] [--host NAME]
                vera finding F-0001
                vera plan F-0001 --owner NAME --due 2027-01-31
                vera remediated F-0001 [--note TEXT]
                vera close F-0001
                vera accept F-0001 --justification TEXT --approver NAME --expires 2027-06-30

              Ask (plain language, answered from the scan)
                vera ask "can john write payroll"                    one question; --json for the full answer
                vera ask                                              interactive: keeps the scan loaded between questions

              Explain
                vera access --account john --path /srv/finance/payroll [--network]
                vera who --path /srv/finance/payroll
                vera classify --path /srv/finance/payroll --level Restricted | --import tags.csv
                vera review --path P --principal NAME --decision keep|remove|clarify --reviewer NAME [--comment TEXT]

              Discover and history
                vera discover --list | --query ID [--new-since SCAN] [--json]
                vera diff [--from SCAN] [--to SCAN]
                vera timeline --path P | --account NAME
                vera tail [--path P]                                  live audit events (Linux, root)
                vera readiness

              Evidence
                vera report --out DIR [--sign KEY.pem] [--org NAME] [--bundles DIR]   sealed evidence pack
                vera verify FILE.vbundle|DIR [--key PUB.pem]
                vera keygen --out KEY.pem
                vera rules | vera scans | vera version

              Setup and integrations
                vera setup [--port N] [--no-browser]                  the setup wizard, in your browser
                vera setup --apply FILE [--secret NAME=VALUE]         unattended setup from an exported file
                vera setup --show | --export FILE
                vera notify --test [--name NAME]                      a test message to each integration
                vera explain F-0001 | --use summary                   AI explanation (if set up)
                vera run-scheduled                                    what the scheduled task runs

              Lab
                vera lab import-windows-fixture --pass 1|2       the Windows lab as a fixture (no Windows needed)
                vera lab export-demo --out demo-data.json        everything the demo page shows

              Common: --db PATH, --config DIR, --settings FILE (or VERA_SETTINGS; "none" ignores settings)
              Defaults come from the settings file when there is one: vera setup --show
            """);
        return 0;
    }

    // ───────────── context ─────────────
    private static VeraStore Store(Args a)
    {
        var db = a.Get("db") ?? (Settings(a)?.Storage.Database is { Length: > 0 } sdb ? sdb : "vera.db");
        if (Path.GetDirectoryName(Path.GetFullPath(db)) is { } dir) Directory.CreateDirectory(dir);
        return new(db);
    }

    private static bool _settingsRead;
    private static VeraSettingsBox? _box;
    private sealed record VeraSettingsBox(Vera.Setup.VeraSettings Settings, string Path);
    /// <summary>The settings file, read once. Command-line options always win over it.</summary>
    private static Vera.Setup.VeraSettings? Settings(Args a) { Load(a); return _box?.Settings; }
    private static string? SettingsPath(Args a) { Load(a); return _box?.Path; }
    private static void Load(Args a)
    {
        if (_settingsRead) return;
        _settingsRead = true;
        try { if (Vera.Setup.VeraSettings.Find(a.Get("settings")) is { } f) _box = new(f.settings, f.path); }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidDataException or IOException or UnauthorizedAccessException)
        { Ui.Warn($"Settings not used ({ex.Message}). Run vera setup to fix them."); }
    }

    private static string ConfigDir(Args a)
    {
        var c = a.Get("config");
        if (c is not null) return c;
        foreach (var d in new[] { "config", Path.Combine(AppContext.BaseDirectory, "config"), Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "config") })
            if (Directory.Exists(d)) return d;
        return "config";
    }

    private static RulesConfig Cfg(Args a)
    {
        var c = RulesConfig.Load(Path.Combine(ConfigDir(a), "rules.json"));
        return Settings(a)?.Policy.ApplyTo(c) ?? c;
    }
    private static Baseline Base(Args a) => Baseline.Load(new[] { Path.Combine(ConfigDir(a), "baseline.linux.json"), Path.Combine(ConfigDir(a), "baseline.windows.json") }.Concat(a.All("baseline")).ToArray());

    private static ScanData Latest(VeraStore s, Args a)
    {
        var id = a.Get("scan");
        if (id is null)
        {
            var scans = s.Scans();
            var host = a.Get("host");
            var pick = host is null ? scans.LastOrDefault() : scans.LastOrDefault(x => x.HostName == host || x.HostId == host);
            id = pick?.Id ?? throw new InvalidOperationException("No scans in the database yet. Run: vera scan");
        }
        return s.LoadScan(id);
    }

    // ───────────── collect ─────────────
    private static ScanData CollectHere(Args a)
    {
        var sw = Stopwatch.StartNew();
        ScanData d;
        // no --root: the folders chosen in setup
        var scope = a.All("root").Count == 0 ? Settings(a)?.Scope : null;
        List<string> Roots() => a.All("root") is { Count: > 0 } r ? r : scope?.Roots ?? new();
        List<string> Excl() => a.All("exclude").Concat(scope?.Exclude ?? new()).ToList();
        var depth = a.Int("depth") ?? scope?.Depth;
        var timeline = !a.Has("no-timeline") && (scope?.Timeline ?? true);
        if (OperatingSystem.IsWindows())
        {
            var roots = Roots();
            d = new Vera.Collect.Windows.WindowsCollector(new Vera.Collect.Windows.WindowsCollectOptions
            {
                Roots = roots.Count > 0 ? roots : new() { @"C:\" }, Exclude = Excl(), Depth = depth, Label = a.Get("label"),
                CollectTimeline = timeline, Progress = Ui.Progress
            }).Collect();
        }
        else
        {
            var roots = Roots();
            var inc = a.All("include") is { Count: > 0 } i0 ? i0 : scope?.Include ?? new();
            d = new Vera.Collect.Linux.LinuxCollector(new Vera.Collect.Linux.LinuxCollectOptions
            {
                Roots = roots.Count > 0 ? roots : new() { "/" }, Include = inc.Count > 0 ? inc : roots.Count > 0 ? new() : new() { "/dev/shm" },
                Exclude = Excl(), Depth = depth, Label = a.Get("label"), CollectTimeline = timeline, Progress = Ui.Progress
            }).Collect();
        }
        Ui.Done($"Collected {d.Objects.Count(o => !o.IsAncestor):N0} objects, {d.Sets.Count:N0} unique permission sets, {d.Principals.Count} principals, {d.Errors.Count} unreadable, in {sw.Elapsed.TotalSeconds:N1}s");
        if (!d.Scan.Elevated) Ui.Warn("Not running elevated: some data (shadow, SACLs, audit configuration, locked folders) is recorded as scan errors.");
        return d;
    }

    private static ECDsa? Signer(Args a)
    {
        var k = a.Get("sign");
        if (k is null && !a.Has("no-sign") && Settings(a)?.Reports is { Sign: true, SigningKey.Length: > 0 } rs && File.Exists(rs.SigningKey)) k = rs.SigningKey;
        if (k is null) return null;
        var ec = ECDsa.Create();
        ec.ImportFromPem(File.ReadAllText(k));
        return ec;
    }

    private static int Collect(Args a)
    {
        var d = CollectHere(a);
        var outPath = a.Get("out") ?? $"{d.Host.Name}-{d.Scan.Finished:yyyyMMdd-HHmmss}.vbundle";
        ScanBundle.Write(d, outPath, Signer(a));
        Ui.Done($"Bundle written: {outPath} ({new FileInfo(outPath).Length / 1024:N0} KB, snapshot {d.Scan.Hash?[..16]}…)");
        return 0;
    }

    /// <summary>
    /// Copies this self-contained executable to the server over scp, runs it with sudo, fetches the bundle and deletes the copy.
    /// Uses the system's OpenSSH client and the operator's own keys; nothing is installed.
    /// </summary>
    private static int Remote(Args a)
    {
        var host = a.Get("host") ?? throw new ArgumentException("--host user@server is required");
        // the host goes on ssh's command line: never let it be read as an option (-oProxyCommand=…)
        if (host.StartsWith('-') || !System.Text.RegularExpressions.Regex.IsMatch(host, @"^([A-Za-z0-9._][A-Za-z0-9._-]*@)?[A-Za-z0-9.\-:\[\]]+$"))
            throw new ArgumentException($"--host must look like user@server, not “{host}”");
        var self = Environment.ProcessPath ?? throw new InvalidOperationException("Cannot locate the vera executable");
        var tmp = $"/tmp/vera-{Guid.NewGuid():N}";
        var sudo = a.Has("sudo") ? "sudo -n " : "";
        var roots = string.Join(" ", a.All("root").Select(r => "--root " + Shell.Posix(r)));
        var outPath = a.Get("out") ?? $"{host.Split('@').Last()}-{DateTime.UtcNow:yyyyMMdd-HHmmss}.vbundle";
        void Run(string file, string args)
        {
            Ui.Step($"{file} {args}");
            var p = Process.Start(new ProcessStartInfo(file, args) { UseShellExecute = false })!;
            p.WaitForExit();
            if (p.ExitCode != 0) throw new InvalidOperationException($"{file} exited with {p.ExitCode}");
        }
        Run("ssh", $"-- {host} mkdir -m 700 {tmp}");
        try
        {
            Run("scp", $"-q -- {Shell.Posix(self)} {host}:{tmp}/vera");
            if (Directory.Exists(Path.Combine(AppContext.BaseDirectory, "config"))) Run("scp", $"-q -r -- {Shell.Posix(Path.Combine(AppContext.BaseDirectory, "config"))} {host}:{tmp}/config");
            Run("ssh", $"-- {host} {sudo}{tmp}/vera collect {roots} --out {tmp}/scan.vbundle");
            Run("ssh", $"-- {host} {sudo}chown $(id -u) {tmp}/scan.vbundle");
            Run("scp", $"-q -- {host}:{tmp}/scan.vbundle {Shell.Posix(outPath)}");
        }
        finally { Run("ssh", $"-- {host} {sudo}rm -rf {tmp}"); }
        Ui.Done($"Remote bundle: {outPath}. The collector was removed from {host}.");
        return 0;
    }

    private static int Import(Args a)
    {
        var file = a.Positional(0) ?? throw new ArgumentException("vera import FILE.vbundle");
        var v = ScanBundle.Verify(file, a.Get("key") is { } k ? File.ReadAllText(k) : null);
        if (!v.ChecksumsOk) throw new InvalidDataException("Bundle failed verification: " + string.Join("; ", v.Problems));
        Ui.Done($"Bundle verified: checksums ok{(v.SignatureOk is null ? ", unsigned" : v.SignatureOk == true ? ", signature ok" : "")}");
        var d = ScanBundle.Read(file);
        using var s = Store(a);
        s.SaveScan(d);
        Ui.Done($"Imported scan {d.Scan.Id} from {d.Host.Name} ({d.Platform})");
        return a.Has("no-analyze") ? 0 : AnalyzeScan(a, s, d);
    }

    private static int Scan(Args a)
    {
        var d = CollectHere(a);
        var bundle = a.Get("out") ?? Path.Combine(Settings(a)?.Storage.Bundles is { Length: > 0 } bd ? bd : "bundles", $"{d.Host.Name}-{d.Scan.Finished:yyyyMMdd-HHmmss}.vbundle");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(bundle))!);
        // The bundle (evidence) and the database (working copy) only read the scan: write both at once.
        var signer = Signer(a);
        var writeBundle = Task.Run(() => { using (Perf.Stage("bundle write")) ScanBundle.Write(d, bundle, signer); });
        using var s = Store(a);
        using (Perf.Stage("sqlite save")) s.SaveScan(d);
        writeBundle.GetAwaiter().GetResult();
        Ui.Done($"Bundle {bundle}; scan {d.Scan.Id} stored");
        return AnalyzeScan(a, s, d);
    }

    private static int Analyze(Args a)
    {
        using var s = Store(a);
        return AnalyzeScan(a, s, Latest(s, a));
    }

    private static int AnalyzeScan(Args a, VeraStore s, ScanData d)
    {
        FindingRegister reg; Analyzer.Outcome o;
        if (Settings(a) is { Classification.Count: > 0 } st) Vera.Setup.ClassificationSync.Apply(st, s, d.Host);
        using (Perf.Stage("load register")) reg = s.LoadRegister();
        using (Perf.Stage("analyze")) o = Analyzer.Analyze(d, reg, s.Classifications(d.Host.Id), Cfg(a), Base(a), s.Reviews(d.Host.Id), a.Date("now"));
        using (Perf.Stage("save register")) s.SaveRegister(reg);
        Ui.Done($"Rules run: {o.Rules.RulesRun.Count} · observations: {o.Rules.Observations.Count} · new findings: {o.Applied.New.Count}");
        foreach (var f in o.Applied.Verified) Ui.Stamp($"{f.Id} VERIFIED  {f.Title}");
        foreach (var f in o.Applied.NoLongerApplies) Ui.Note($"{f.Id} closed, no longer applies (same scan, new classification or baseline; not a fix): {f.Title}");
        foreach (var f in o.Applied.VerificationFailed) Ui.Warn($"{f.Id} verification failed: {f.Title}");
        foreach (var f in o.Applied.Reopened) Ui.Warn($"{f.Id} reopened: {f.Title}");
        foreach (var (f, why) in o.Applied.NotVerifiable) Ui.Note($"{f.Id} not verified: {why}");
        foreach (var u in o.Rules.CannotEvaluate) Ui.Note($"{u.RuleId} could not evaluate {u.TargetKey}: {u.Reason}");
        foreach (var (r, e) in o.Rules.Failures) Ui.Error($"{r} failed: {e}");
        if (!a.Has("no-notify")) SetupCommands.Send(Settings(a), SettingsPath(a), reg, o.Applied, d);
        return 0;
    }

    // ───────────── register ─────────────
    private static int Findings(Args a)
    {
        using var s = Store(a);
        var reg = s.LoadRegister();
        var hosts = s.Hosts().ToDictionary(h => h.Id, h => h.Name);
        var status = a.Get("status") ?? "open";
        var rows = reg.Findings.Select(f => (f, i: reg.Latest(f.Id)))
            .Where(x => status == "all" || (status == "open" ? FindingRegister.IsOpen(x.f) : x.f.Status.ToString().Equals(status, StringComparison.OrdinalIgnoreCase)))
            .Where(x => a.Get("rating") is not { } r || x.i?.Rating.ToString().Equals(r, StringComparison.OrdinalIgnoreCase) == true)
            .Where(x => a.Get("host") is not { } h || hosts.GetValueOrDefault(x.f.HostId) == h)
            .OrderByDescending(x => x.i?.Score ?? 0).ThenBy(x => x.f.Id).ToList();
        if (a.Has("json"))
        {
            Console.WriteLine(Json.Write(rows.Select(x => new { x.f.Id, x.f.RuleId, Host = hosts.GetValueOrDefault(x.f.HostId), x.f.TargetKey, Status = x.f.Status.ToString(), Rating = x.i?.Rating.ToString(), x.i?.Score, x.f.Title })));
            return 0;
        }
        Ui.Table(new[] { "ID", "Rating", "Rule", "Host", "Status", "Finding" },
            rows.Select(x => new[] { x.f.Id, $"{x.i?.Rating} {x.i?.Score}", x.f.RuleId, hosts.GetValueOrDefault(x.f.HostId, x.f.HostId), x.f.Status.ToString(), x.f.Title }),
            colour: (r, c) => c == 1 ? Ui.RatingColour(r[1]) : c == 4 && r[4] == "Verified" ? Ui.Green : null);
        Console.WriteLine($"\n{rows.Count} finding(s)");
        return 0;
    }

    private static int FindingDetail(Args a)
    {
        using var s = Store(a);
        var reg = s.LoadRegister();
        var f = reg.Get(a.Positional(0) ?? "") ?? throw new KeyNotFoundException("No such finding");
        var i = reg.Latest(f.Id);
        var rule = RuleEngine.Get(f.RuleId);
        Console.WriteLine($"{Ui.Bold(f.Id)}  {Ui.RatingColour(i?.Rating.ToString() ?? "")}{i?.Rating} {i?.Score}{Ui.Reset}  {f.Status}");
        Console.WriteLine(Ui.Bold(f.Title));
        Console.WriteLine($"{f.RuleId} {rule?.Name} · {rule?.Controls}");
        if (i is not null)
        {
            Console.WriteLine($"Score: impact {i.Impact} ({i.Classification}) × likelihood {i.Likelihood} = {i.Score}" + (i.AffectedCount > 1 ? $" · affected {i.AffectedCount:N0}" : ""));
            foreach (var (k, v) in Json.Read<Dictionary<string, string>>(i.EvidenceJson)) Console.WriteLine($"  {k,-22} {v.Replace("\n", "\n" + new string(' ', 25))}");
            Console.WriteLine($"\nRecommendation: {i.Recommendation}");
            if (i.Remediation is not null) Console.WriteLine($"\n  {Ui.Dim}# copy only; VERA never runs commands{Ui.Reset}\n  {i.Remediation}");
        }
        Console.WriteLine("\nHistory:");
        foreach (var e in reg.Events.Where(e => e.FindingId == f.Id)) Console.WriteLine($"  {e.Time:yyyy-MM-dd HH:mm}  {e.Actor,-12} {(e.From is null ? "" : e.From + " → ")}{e.To}  {e.Note}");
        return 0;
    }

    private static int Mutate(Args a, Action<FindingRegister, string, string> act)
    {
        using var s = Store(a);
        var reg = s.LoadRegister();
        var id = a.Positional(0) ?? throw new ArgumentException("Finding ID required");
        act(reg, id, a.Get("actor") ?? Environment.UserName);
        s.SaveRegister(reg);
        var f = reg.Get(id)!;
        Ui.Done($"{f.Id} is now {f.Status}");
        return 0;
    }

    private static int Plan(Args a) => Mutate(a, (r, id, who) => r.Plan(id, a.Get("owner") ?? throw new ArgumentException("--owner required"), DateOnly.Parse(a.Get("due") ?? throw new ArgumentException("--due required")), who, a.Date("now") ?? DateTimeOffset.UtcNow, a.Get("note")));
    private static int Remediated(Args a) => Mutate(a, (r, id, who) => r.MarkRemediated(id, who, a.Date("now") ?? DateTimeOffset.UtcNow, a.Get("note")));
    private static int Close(Args a) => Mutate(a, (r, id, who) => r.Close(id, who, a.Date("now") ?? DateTimeOffset.UtcNow, a.Get("note")));
    private static int Accept(Args a) => Mutate(a, (r, id, who) => r.Accept(id, a.Get("justification") ?? "", a.Get("approver") ?? "", DateOnly.Parse(a.Get("expires") ?? throw new ArgumentException("--expires required")), who, a.Date("now") ?? DateTimeOffset.UtcNow));

    // ───────────── explain ─────────────
    private static int Access(Args a)
    {
        using var s = Store(a);
        var d = Latest(s, a);
        var name = a.Get("account") ?? throw new ArgumentException("--account required");
        var p = d.PrincipalByName(name) ?? throw new KeyNotFoundException($"No account {name} in scan {d.Scan.Id}");
        var path = a.Get("path") ?? throw new ArgumentException("--path required");
        var r = new AccessService(d).Evaluate(p.Id, path, a.Has("network"));
        Console.WriteLine($"{Ui.Bold(r.AccountName)} on {Ui.Bold(path)} ({d.Platform}{(d.Platform == Platform.Windows ? ", " + r.Mode : "")})\n");
        foreach (var x in r.Rights.Values)
        {
            Console.WriteLine($"  {(x.Allowed ? Ui.Green + "✓" : Ui.Red + "✗")}{Ui.Reset} {x.Right,-18} {x.Reason}");
            if (x.Chain.Count > 0) Console.WriteLine($"    {Ui.Dim}{string.Join(" → ", x.Chain)}{Ui.Reset}");
        }
        foreach (var n in r.Notes) Ui.Note(n);
        return 0;
    }

    private static int Who(Args a)
    {
        using var s = Store(a);
        var d = Latest(s, a);
        var path = a.Get("path") ?? throw new ArgumentException("--path required");
        var view = new AccessService(d).ObjectView(path, a.Has("network"));
        Ui.Table(new[] { "Principal", "Kind", "Rights", "How" }, view.Select(v => new[] { v.Name, v.Kind, string.Join(", ", v.Rights), string.Join(" → ", v.Chain) }));
        return 0;
    }

    private static int Classify(Args a)
    {
        using var s = Store(a);
        var hostId = a.Get("host") is { } hn ? s.Hosts().First(h => h.Name == hn || h.Id == hn).Id : s.Hosts().LastOrDefault()?.Id ?? throw new InvalidOperationException("Import a scan first");
        if (a.Get("import") is { } csv)
        {
            var n = 0;
            foreach (var line in File.ReadAllLines(csv).Skip(1))
            {
                var f = line.Split(',');
                if (f.Length < 3) continue;
                var h = s.Hosts().FirstOrDefault(x => x.Name == f[0].Trim() || x.Id == f[0].Trim())?.Id ?? hostId;
                s.Classify(new ClassificationTag { HostId = h, Path = f[1].Trim(), Level = Enum.Parse<Classification>(f[2].Trim(), true), SetBy = Environment.UserName, SetOn = DateTimeOffset.UtcNow });
                n++;
            }
            Ui.Done($"Imported {n} classification tags");
            return 0;
        }
        var path = a.Get("path") ?? throw new ArgumentException("--path required");
        var level = Enum.Parse<Classification>(a.Get("level") ?? throw new ArgumentException("--level required"), true);
        s.Classify(new ClassificationTag { HostId = hostId, Path = path, Level = level, SetBy = a.Get("actor") ?? Environment.UserName, SetOn = DateTimeOffset.UtcNow });
        Ui.Done($"{path} is {level}. Run vera analyze to re-score.");
        return 0;
    }

    private static int Review(Args a)
    {
        using var s = Store(a);
        var d = Latest(s, a);
        var path = a.Get("path") ?? throw new ArgumentException("--path required");
        if (a.Has("all"))
        {
            var ch = (a.Get("decision") ?? "keep").ToLowerInvariant() switch { "keep" => ReviewChoice.Keep, "remove" => ReviewChoice.Remove, _ => ReviewChoice.NeedsClarification };
            return LabCommands.ReviewAll(a, s, d, path, ch);
        }
        if (a.Get("principal") is null)
        {
            var view = new AccessService(d).ObjectView(path);
            Console.WriteLine($"Access review for {Ui.Bold(path)}: record a decision for each principal with vera review --path … --principal NAME --decision keep|remove|clarify\n");
            Ui.Table(new[] { "Principal", "Kind", "Rights", "How" }, view.Select(v => new[] { v.Name, v.Kind, string.Join(", ", v.Rights), v.How }));
            return 0;
        }
        var pname = a.Get("principal")!;
        var pid = pname.StartsWith("sshkey:") ? pname : d.PrincipalByName(pname)?.Id ?? throw new KeyNotFoundException($"No principal {pname}");
        var choice = (a.Get("decision") ?? "").ToLowerInvariant() switch { "keep" => ReviewChoice.Keep, "remove" => ReviewChoice.Remove, _ => ReviewChoice.NeedsClarification };
        var dec = new ReviewDecision { Id = Guid.NewGuid().ToString("N")[..12], HostId = d.Host.Id, ScanId = d.Scan.Id, Path = path, PrincipalId = pid, Decision = choice, Comment = a.Get("comment"), Reviewer = a.Get("reviewer") ?? Environment.UserName, DecidedOn = a.Date("now") ?? DateTimeOffset.UtcNow };
        s.AddReview(dec);
        if (choice == ReviewChoice.Remove)
        {
            var reg = s.LoadRegister();
            var f = reg.RaiseFromReview(d, dec, d.NameOf(pid), dec.DecidedOn);
            s.SaveRegister(reg);
            Ui.Done($"Decision recorded; {f.Id} raised to remove {d.NameOf(pid)}");
        }
        else Ui.Done("Decision recorded");
        return 0;
    }

    // ───────────── discover and history ─────────────
    private static List<QueryDef> Library(Args a, VeraStore s)
    {
        var f = Path.Combine(ConfigDir(a), "discovery-queries.json");
        var lib = File.Exists(f) ? DiscoveryEngine.LoadLibrary(f) : new List<QueryDef>();
        lib.AddRange(s.SavedQueries().Where(q => lib.All(l => l.Id != q.Id)));
        return lib;
    }

    private static int Discover(Args a)
    {
        using var s = Store(a);
        var d = Latest(s, a);
        var lib = Library(a, s).Where(q => q.RunsOn(d.Platform)).ToList();
        if (a.Has("list") || a.Get("query") is null)
        {
            Ui.Table(new[] { "ID", "Query", "Equivalent command" }, lib.Select(q => new[] { q.Id, q.Name, q.Command }));
            return 0;
        }
        var q = lib.FirstOrDefault(x => x.Id == a.Get("query")) ?? throw new KeyNotFoundException($"No query {a.Get("query")}");
        var since = a.Get("new-since") is { } sid ? s.LoadScan(sid) : null;
        var eng = new DiscoveryEngine(d, new ClassificationResolver(s.Classifications(d.Host.Id), d.Host.Id, d.Platform), Cfg(a), since);
        var r = eng.Run(q);
        if (a.Has("json")) { Console.WriteLine(Json.Write(r)); return 0; }
        Console.WriteLine($"{Ui.Bold(q.Name)}  {Ui.Dim}{r.Rows.Count} result(s) from {r.Scanned:N0} objects in {r.Milliseconds:N0} ms{Ui.Reset}");
        Console.WriteLine($"{q.Why}\n{Ui.Dim}Equivalent: {q.Command}{Ui.Reset}\n");
        Ui.Table(new[] { "Path", "Type", "Owner", "Permissions", "Note" }, r.Rows.Select(x => new[] { x.Path, x.Type, x.Owner, x.Permissions, x.Note }));
        return 0;
    }

    private static AskContext AskContextFor(Args a, VeraStore s)
    {
        ScanData d;
        using (Perf.Stage("ask: load scan")) d = Latest(s, a);
        var prevId = s.PreviousScan(d.Scan.Id);
        return new AskContext
        {
            D = d, Previous = prevId is null ? null : s.LoadScan(prevId), Register = s.LoadRegister(),
            Cls = new ClassificationResolver(s.Classifications(d.Host.Id), d.Host.Id, d.Platform), Cfg = Cfg(a), Queries = Library(a, s)
        };
    }

    private static int AskCmd(Args a)
    {
        using var s = Store(a);
        var question = string.Join(" ", Enumerable.Range(0, 64).Select(a.Positional).TakeWhile(x => x is not null));
        var ctx = AskContextFor(a, s);
        if (a.Get("batch") is { } batch)
        {
            // one question per line → one JSON line with the intent key (used to check the demo's parser port)
            foreach (var line in File.ReadAllLines(batch).Where(l => l.Trim().Length > 0 && !l.StartsWith('#')))
            {
                var it = Vera.Engine.Ask.Parse(ctx, line);
                Console.WriteLine(Json.Write(new { Q = line, it.Key, it.Corrections }, false));
            }
            return 0;
        }
        if (question.Length > 0)
        {
            var ans = Vera.Engine.Ask.Run(ctx, question);
            if (a.Has("json")) Console.WriteLine(Json.Write(ans));
            else PrintAnswer(ctx, ans);
            return 0;
        }
        Console.WriteLine($"{Ui.Brand("VERA")} {Ui.Dim}· ask about {ctx.D.Host.Name} ({ctx.D.Objects.Count:N0} objects, scan {ctx.D.Scan.Finished:MMM d HH:mm} UTC). Empty line or Ctrl-D to leave.{Ui.Reset}");
        Console.WriteLine($"{Ui.Dim}Try: {string.Join(" · ", Vera.Engine.Ask.Examples(ctx).Take(4))}{Ui.Reset}");
        List<string> last = new();
        while (true)
        {
            Console.Write($"\n{Ui.Green}?{Ui.Reset} ");
            var line = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(line)) return 0;
            // a number picks a suggested follow-up from the previous answer
            if (int.TryParse(line.Trim(), out var n) && n >= 1 && n <= last.Count) { line = last[n - 1]; Console.WriteLine($"{Ui.Dim}{line}{Ui.Reset}"); }
            var ans = Vera.Engine.Ask.Run(ctx, line);
            PrintAnswer(ctx, ans);
            last = ans.FollowUps;
        }
    }

    private static void PrintAnswer(AskContext ctx, AskAnswer ans)
    {
        if (ans.Intent.Kind != AskKind.Help) Console.WriteLine($"{Ui.Dim}Understood: {ans.Understood}{(ans.Intent.Corrections.Count > 0 ? "  (" + string.Join("; ", ans.Intent.Corrections) + ")" : "")}{Ui.Reset}");
        var col = ans.Verdict switch { "yes" => Ui.Green, "no" => Ui.Red, "partly" => Ui.Amber, _ => "" };
        Console.WriteLine($"{col}{Ui.Bold(ans.Headline)}{Ui.Reset}");
        if (ans.Rights.Count > 0)
            Console.WriteLine("  " + string.Join("   ", ans.Rights.Select(r => $"{(r.Allowed ? Ui.Green + "✓" : Ui.Red + "✗")}{Ui.Reset} {r.Right}")));
        foreach (var b in ans.Blocks)
        {
            Console.WriteLine($"\n{Ui.Bold(b.Title)}");
            if (b.Rows.Count > 0)
            {
                if (b.Columns.Count <= 1 || b.Columns.All(c => c.Length == 0)) foreach (var r in b.Rows) Console.WriteLine($"  {(b.Columns.Count == 1 && b.Title == "Why" ? "→ " : "")}{string.Join("  ", r.Select((x, i) => i == 0 && b.Columns.All(c => c.Length == 0) ? $"{Ui.Dim}{x,-14}{Ui.Reset}" : x))}");
                else Ui.Table(b.Columns.ToArray(), b.Rows.Select(r => r.ToArray()), (r, c) => b.Columns[c] == "Rating" ? Ui.RatingColour(r[c]) : null);
            }
            if (b.Note is not null) Console.WriteLine($"  {Ui.Dim}{b.Note}{Ui.Reset}");
            if (b.Command is not null) Console.WriteLine($"  {Ui.Dim}${Ui.Reset} {b.Command}");
        }
        if (ans.FindingIds.Count > 0 && ans.Intent.Kind is not (AskKind.Findings or AskKind.Finding))
        {
            var reg = ctx.Register;
            Console.WriteLine($"\n{Ui.Bold("Related findings")}");
            foreach (var id in ans.FindingIds.Take(8)) { var f = reg.Get(id)!; var i = reg.Latest(id); Console.WriteLine($"  {id}  {Ui.RatingColour(i?.Rating.ToString() ?? "")}{i?.Rating,-8}{Ui.Reset} {f.Status,-18} {f.Title}"); }
        }
        if (ans.FollowUps.Count > 0)
            Console.WriteLine($"\n{Ui.Dim}Next: {string.Join("   ", ans.FollowUps.Select((f, i) => $"[{i + 1}] {f}"))}{Ui.Reset}");
        Console.WriteLine($"{Ui.Dim}{ans.Milliseconds:N1} ms{Ui.Reset}");
    }

    private static int Diff(Args a)
    {
        using var s = Store(a);
        var to = a.Get("to") is { } t ? s.LoadScan(t) : Latest(s, a);
        var fromId = a.Get("from") ?? s.PreviousScan(to.Scan.Id) ?? throw new InvalidOperationException("No earlier scan of this host");
        var items = SnapshotDiff.Compare(s.LoadScan(fromId), to);
        Ui.Table(new[] { "Change", "Path", "Before", "After" }, items.Select(i => new[] { i.Kind.ToString(), i.Path, i.Before ?? "", i.After ?? "" }));
        Console.WriteLine($"\n{items.Count} change(s) between {fromId} and {to.Scan.Id}");
        return 0;
    }

    private static int TimelineCmd(Args a)
    {
        using var s = Store(a);
        var d = Latest(s, a);
        var events = new List<TimelineEvent>(d.Events);
        if (s.PreviousScan(d.Scan.Id) is { } prev)
        {
            var before = s.LoadScan(prev);
            events.AddRange(SnapshotDiff.ToTimeline(before, d, SnapshotDiff.Compare(before, d)));
        }
        IEnumerable<TimelineEvent> sel = events;
        if (a.Get("path") is { } p)
        {
            sel = sel.Where(e => e.Path is not null && PathUtil.IsUnderOrEqual(e.Path, p, d.Platform));
            if (d.Get(p) is { } o) sel = sel.Concat(SnapshotDiff.Timestamps(d, o));
        }
        if (a.Get("account") is { } acct) sel = sel.Where(e => e.Account == acct || (e.AccountId is not null && d.NameOf(e.AccountId) == acct));
        var list = sel.OrderBy(e => e.Time).ToList();
        foreach (var e in list)
            Console.WriteLine($"{e.Time:yyyy-MM-dd HH:mm:ss}  {Ui.Source(e.Source),-22} {Ui.Dim}{e.Confidence,-11}{Ui.Reset} {e.EventType,-20} {e.Path ?? ""}  {e.Detail}");
        var sources = new[] { TimelineSource.Auditd, TimelineSource.Journald, TimelineSource.AuthLog, TimelineSource.Wtmp, TimelineSource.WindowsSecurityLog };
        foreach (var src in sources.Where(x => d.Platform == Platform.Linux ? x != TimelineSource.WindowsSecurityLog : x == TimelineSource.WindowsSecurityLog))
            if (!d.Events.Any(e => e.Source == src)) Ui.Note($"No {src} events in this scan: VERA cannot show activity the system never recorded.");
        return 0;
    }

    private static int Tail(Args a)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("Live tail reads /var/log/audit/audit.log; on Windows use the Timeline view in the app.");
        var path = a.Get("log") ?? "/var/log/audit/audit.log";
        var filter = a.Get("path");
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        Ui.Note($"Following {path}. Ctrl+C to stop. Nothing runs after you stop.");
        var names = Vera.Collect.Linux.Native.Accounts().GroupBy(p => p.Uid.ToString()).ToDictionary(g => g.Key, g => g.First().Name);
        var task = Task.Run(async () =>
        {
            await foreach (var e in Vera.Timeline.LinuxEventReader.Tail("live", path, u => names.GetValueOrDefault(u), cts.Token))
                if (filter is null || (e.Path is not null && e.Path.StartsWith(filter)))
                    Console.WriteLine($"{e.Time:HH:mm:ss}  {e.EventType,-20} {e.Path ?? ""}  {e.Detail}");
        });
        task.Wait();
        return 0;
    }

    private static int Readiness(Args a)
    {
        using var s = Store(a);
        var d = Latest(s, a);
        var au = d.Host.Audit;
        var cls = new ClassificationResolver(s.Classifications(d.Host.Id), d.Host.Id, d.Platform);
        void Line(bool ok, string text) => Console.WriteLine($"  {(ok ? Ui.Green + "✓" : Ui.Red + "✗")}{Ui.Reset} {text}");
        Console.WriteLine($"Audit readiness · {d.Host.Name} ({d.Platform})\n");
        if (d.Platform == Platform.Linux)
        {
            Line(au.Installed, "auditd installed");
            Line(au.Enabled, "auditd running");
            Line(au.LogCapacityBytes >= 192L << 20, $"audit log space {au.LogCapacityBytes >> 20} MB (192 MB minimum)");
            Line(au.JournalPersistent, "journald keeps logs on disk");
        }
        else
        {
            Line(au.Enabled, "File System auditing records Success");
            Line(au.LogCapacityBytes >= 192L << 20, $"Security log maximum {au.LogCapacityBytes >> 20} MB (192 MB minimum)");
        }
        foreach (var (p, l) in cls.Tags.Where(t => t.Value >= Classification.Confidential))
        {
            var o = d.Get(p);
            var ok = d.Platform == Platform.Linux ? au.Watches.Any(w => PathUtil.IsUnderOrEqual(p, w.Path, Platform.Linux) && w.Perms.Contains('w')) : o is not null && d.SetOf(o).HasSacl;
            Line(ok, $"{l} {p} is audited");
        }
        if (au.OldestEvent is { } oe) Ui.Note($"Oldest audit event held: {Time.FromUnix(oe):yyyy-MM-dd}");
        return 0;
    }

    // ───────────── evidence ─────────────
    private static int Report(Args a)
    {
        using var s = Store(a);
        var reg = s.LoadRegister();
        var scans = s.Hosts().Select(h => s.LatestScan(h.Id)).Where(x => x is not null).Select(x => s.LoadScan(x!)).ToList();
        var changes = new Dictionary<string, List<DiffItem>>();
        foreach (var d in scans) if (s.PreviousScan(d.Scan.Id) is { } p) changes[d.Host.Name] = SnapshotDiff.Compare(s.LoadScan(p), d);
        var input = new ReportInput { Register = reg, Scans = scans, Tags = s.Classifications(), Reviews = s.Reviews(), Changes = changes, Organisation = a.Get("org") ?? Settings(a)?.OrganisationForReports ?? "", Now = a.Date("now") ?? DateTimeOffset.UtcNow };
        var dir = a.Get("out") ?? Path.Combine(Settings(a)?.Storage.Evidence ?? "", $"evidence-{DateTime.UtcNow:yyyyMMdd-HHmm}");
        var bdir = a.Get("bundles") ?? (Settings(a)?.Storage.Bundles is { Length: > 0 } sb ? sb : "bundles");
        var bundles = Directory.Exists(bdir) ? Directory.GetFiles(bdir, "*.vbundle") : Array.Empty<string>();
        var files = ReportBuilder.EvidencePack(input, dir, a.Has("no-bundles") ? Array.Empty<string>() : bundles, Signer(a));
        Ui.Done($"Evidence pack: {dir} ({files.Count} files{(Signer(a) is not null ? ", signed" : "")})");
        foreach (var f in files.Where(f => f.StartsWith("reports/"))) Console.WriteLine($"  {f}");
        return 0;
    }

    private static int Verify(Args a)
    {
        var target = a.Positional(0) ?? throw new ArgumentException("vera verify FILE.vbundle|DIR");
        var key = a.Get("key") is { } k ? File.ReadAllText(k) : null;
        if (Directory.Exists(target))
        {
            var (ok, problems) = ReportBuilder.VerifyPack(target, key);
            if (ok) Ui.Stamp("Evidence pack intact"); else foreach (var p in problems) Ui.Error(p);
            return ok ? 0 : 1;
        }
        var v = ScanBundle.Verify(target, key);
        if (v.Ok) Ui.Stamp($"Bundle intact{(v.SignatureOk == true ? " and signed" : "")}");
        foreach (var p in v.Problems) (v.Ok ? (Action<string>)Ui.Note : Ui.Error)(p);
        return v.Ok ? 0 : 1;
    }

    private static int Keygen(Args a)
    {
        var path = a.Get("out") ?? "vera-signing.pem";
        using var k = ScanBundle.NewKey();
        File.WriteAllText(path, k.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(Path.ChangeExtension(path, ".pub.pem"), k.ExportSubjectPublicKeyInfoPem());
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Ui.Done($"Signing key {path}; share {Path.ChangeExtension(path, ".pub.pem")} with whoever verifies your evidence");
        return 0;
    }

    private static int ExplainCmd(Args a)
    {
        using var s = Store(a);
        return SetupCommands.Explain(a, s, Settings(a), SettingsPath(a));
    }

    /// <summary>
    /// The scheduled task: scan this computer (and each server in setup), analyse, notify, and optionally write an evidence pack.
    /// One server failing does not stop the others. Output goes to the console and to a dated log beside the database.
    /// </summary>
    private static int RunScheduled(Args a)
    {
        var st = Settings(a) ?? throw new InvalidOperationException("No settings. Run vera setup first.");
        var logDir = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(st.Storage.Database))!, "logs");
        Directory.CreateDirectory(logDir);
        var log = Path.Combine(logDir, $"run-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        using var file = new StreamWriter(log) { AutoFlush = true };
        var console = Console.Out;
        Console.SetOut(new Tee(console, file));
        var failures = 0;
        try
        {
            Ui.Step($"VERA {typeof(Program).Assembly.GetName().Version?.ToString(3)} scheduled run on {Environment.MachineName}, {DateTime.Now:yyyy-MM-dd HH:mm}");
            try { Scan(a); } catch (Exception ex) { failures++; Ui.Error($"Scan of this computer failed: {ex.Message}"); }
            if (st.Mode == "workstation")
                foreach (var h in st.Scope.Remote)
                {
                    try
                    {
                        var bundle = Path.Combine(st.Storage.Bundles, $"{(h.Name.Length > 0 ? h.Name : h.Address.Split('@').Last())}-{DateTime.UtcNow:yyyyMMdd-HHmmss}.vbundle");
                        var args = new List<string> { "remote", "--host", h.Address, "--out", bundle };
                        if (h.Sudo) args.Add("--sudo");
                        foreach (var r in h.Roots) { args.Add("--root"); args.Add(r); }
                        Remote(new Args(args.ToArray()));
                        var imp = new List<string> { "import", bundle };
                        if (a.Get("settings") is { } sp) { imp.Add("--settings"); imp.Add(sp); }
                        Import(new Args(imp.ToArray()));
                    }
                    catch (Exception ex) { failures++; Ui.Error($"{h.Name} ({h.Address}): {ex.Message}"); }
                }
            if (st.Schedule.EvidencePack)
                try { Report(a); } catch (Exception ex) { failures++; Ui.Error($"Evidence pack failed: {ex.Message}"); }
            Ui.Done($"Run finished{(failures > 0 ? $" with {failures} problem(s)" : "")}. Log: {log}");
        }
        finally { Console.SetOut(console); }
        return failures == 0 ? 0 : 1;
    }

    private sealed class Tee(TextWriter a, TextWriter b) : TextWriter
    {
        private static readonly System.Text.RegularExpressions.Regex Ansi = new("\u001b\\[[0-9;]*m", System.Text.RegularExpressions.RegexOptions.Compiled);
        public override System.Text.Encoding Encoding => a.Encoding;
        public override void Write(char c) { a.Write(c); b.Write(c); }
        public override void Write(string? s) { a.Write(s); b.Write(s is null ? null : Ansi.Replace(s, "")); }
        public override void WriteLine(string? s) { a.WriteLine(s); b.WriteLine(s is null ? null : Ansi.Replace(s, "")); }
    }

    private static int Rules(Args a)
    {
        Ui.Table(new[] { "ID", "Rule", "Platforms", "L", "Controls" },
            RuleEngine.All.Select(r => new[] { r.Id, r.Name, string.Join("+", r.Platforms), r.BaseLikelihood.ToString(), r.Controls }));
        return 0;
    }

    private static int Lab(Args a)
    {
        using var s = Store(a);
        return a.Positional(0) switch
        {
            "import-windows-fixture" => LabCommands.ImportWindowsFixture(a, s),
            "export-demo" => LabCommands.Export(a, s, _ => Cfg(a)),
            _ => throw new ArgumentException("vera lab import-windows-fixture | export-demo")
        };
    }

    private static int Scans(Args a)
    {
        using var s = Store(a);
        Ui.Table(new[] { "Scan", "Host", "Platform", "Finished", "Objects", "Errors", "Label" },
            s.Scans().Select(x => new[] { x.Id, x.HostName, x.Platform.ToString(), x.Finished.ToString("yyyy-MM-dd HH:mm"), x.Objects.ToString("N0"), x.Errors.ToString("N0"), x.Label ?? "" }));
        return 0;
    }
}
