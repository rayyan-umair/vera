using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using Vera.Core;
using Vera.Data;
using Vera.Engine;
using Vera.Engine.Access;
using Vera.Engine.Rules;
using Vera.Reports;

namespace Vera.App.ViewModels;

public abstract class Vm : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        return true;
    }
    protected void Raise([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>
/// Errors never close the window: every button, page load and host switch reports here instead. The message shows
/// under the page title and the details go to vera-app.log (in %LOCALAPPDATA%\VERA on Windows).
/// </summary>
public static class AppErrors
{
    public static event Action<string>? Reported;
    public static string LogPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VERA", "vera-app.log");

    public static void Log(Exception ex, string where)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
            File.AppendAllText(LogPath, $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}  {where}{Environment.NewLine}{ex}{Environment.NewLine}{Environment.NewLine}");
        }
        catch { /* logging must never be the next failure */ }
    }

    public static void Report(Exception ex, string where)
    {
        Log(ex, where);
        Reported?.Invoke($"{where} failed: {ex.Message}  (details in {LogPath})");
    }

    public static void Guard(string where, Action a)
    {
        try { a(); } catch (Exception ex) { Report(ex, where); }
    }
}

public sealed class Command(Action<object?> run, Func<object?, bool>? can = null) : ICommand
{
    public event EventHandler? CanExecuteChanged;
    public bool CanExecute(object? p) { try { return can?.Invoke(p) ?? true; } catch (Exception ex) { AppErrors.Log(ex, "command check"); return false; } }
    public void Execute(object? p) => AppErrors.Guard("That action", () => run(p));
    public void Refresh() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

/// <summary>Shared state for every section: the database, the selected host, its latest scan and the register.</summary>
public sealed class Workspace
{
    public VeraStore Store { get; }
    /// <summary>What setup saved, or null. Read once: the app asks for a restart after setup changes it.</summary>
    public Vera.Setup.VeraSettings? Settings { get; } = Vera.Setup.VeraSettings.TryFind(null);
    public RulesConfig Config { get; }
    public Baseline Baseline { get; } = Baseline.Load(Path.Combine(AppContext.BaseDirectory, "config", "baseline.linux.json"), Path.Combine(AppContext.BaseDirectory, "config", "baseline.windows.json"));
    public Workspace(string db)
    {
        Store = new VeraStore(db);
        var rules = RulesConfig.Load(Path.Combine(AppContext.BaseDirectory, "config", "rules.json"));
        Config = Settings?.Policy.ApplyTo(rules) ?? rules;
    }
    public string? HostId { get; set; }
    private ScanData? _scan;
    public ScanData? Scan => HostId is null ? null : _scan ??= Store.LatestScan(HostId) is { } id ? Store.LoadScan(id) : null;
    private (string forScan, ScanData? data) _previous = ("", null);
    /// <summary>The scan before the current one, kept in memory: loading it again for every key typed in a filter is slow.</summary>
    public ScanData? Previous
    {
        get
        {
            if (Scan is not { } s) return null;
            if (_previous.forScan != s.Scan.Id) _previous = (s.Scan.Id, Store.PreviousScan(s.Scan.Id) is { } id ? Store.LoadScan(id) : null);
            return _previous.data;
        }
    }
    public void Invalidate() { _scan = null; _previous = ("", null); }
    /// <summary>Runs long work off the window's thread, then hands the outcome back to it.</summary>
    public static void Background<T>(Func<T> work, Action<T> done, Action<Exception> failed) => Task.Run(() =>
    {
        try { var r = work(); Avalonia.Threading.Dispatcher.UIThread.Post(() => AppErrors.Guard("Showing the result", () => done(r))); }
        catch (Exception ex) { AppErrors.Log(ex, "background work"); Avalonia.Threading.Dispatcher.UIThread.Post(() => failed(ex)); }
    });
    public ClassificationResolver Cls => new(Store.Classifications(HostId), HostId ?? "", Scan?.Platform ?? Platform.Linux);
}

public sealed class ShellViewModel : Vm
{
    public Workspace W { get; }
    public ObservableCollection<HostInfo> Hosts { get; } = new();
    private HostInfo? _host;
    public HostInfo? Host
    {
        get => _host;
        set { if (Set(ref _host, value)) { W.HostId = value?.Id; W.Invalidate(); AppErrors.Guard("Loading " + (value?.Name ?? "the host"), () => Current?.Reload()); Raise(nameof(Status)); } }
    }
    public string Status => SafeScan() is { } s ? $"{s.Host.Name} · {s.Platform} · scanned {s.Scan.Finished:yyyy-MM-dd HH:mm} UTC as {s.Scan.RanAs} · {s.Errors.Count:N0} unreadable" : "No scans yet. Add a host and run a scan.";

    private ScanData? SafeScan() { try { return W.Scan; } catch (Exception ex) { AppErrors.Log(ex, "loading the latest scan"); return null; } }

    public SectionVm[] Sections { get; }
    /// <summary>The Ask section, also reachable from the bar above every page (Ctrl+K).</summary>
    public AskVm Asker { get; }
    private string _ask = "";
    public string AskText { get => _ask; set => Set(ref _ask, value); }
    public ICommand AskFromBar => new Command(_ => { var q = AskText; AskText = ""; Asker.Ask(q); });
    private bool _dark;
    public bool Dark { get => _dark; set { if (Set(ref _dark, value)) ThemeChanged?.Invoke(value); } }
    public event Action<bool>? ThemeChanged;
    public ICommand ToggleTheme => new Command(_ => Dark = !Dark);
    /// <summary>True until a settings file exists. The setup wizard runs in the browser, served by this process on the loopback address.</summary>
    public bool NeedsSetup => !SettingsOff && !Vera.Setup.SetupPaths.MachineSetupLocked() && Locate() is null;
    private static string? Locate() { try { return Vera.Setup.SetupPaths.Locate(); } catch (FileNotFoundException) { return null; } }
    /// <summary>VERA_SETTINGS=none in the environment this app was started from (the lab scripts once left it set).</summary>
    public static bool SettingsOff => string.Equals(Environment.GetEnvironmentVariable("VERA_SETTINGS"), "none", StringComparison.OrdinalIgnoreCase);
    private Vera.Setup.WizardServer? _wizard;
    private string _setupMessage = "";
    public string SetupMessage { get => _setupMessage; set { if (Set(ref _setupMessage, value)) Raise(nameof(HasSetupMessage)); } }
    public bool HasSetupMessage => SetupMessage.Length > 0;
    public ICommand OpenSetup => new Command(_ =>
    {
        if (_wizard is null || _wizard.Completion.IsCompleted)
        {
            _wizard = new Vera.Setup.WizardServer().Start();
            _wizard.Applied += r => Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                Raise(nameof(NeedsSetup));
                SetupMessage = r.All(x => x.Ok) ? "Setup saved. Restart VERA to open the database chosen in setup." : "Setup finished with problems; see the setup page.";
            });
        }
        if (!Vera.Setup.WizardServer.OpenBrowser(_wizard.Url)) SetupMessage = "Open this address in a browser: " + _wizard.Url;
    });
    private SectionVm? _current;
    public SectionVm? Current { get => _current; set { if (Set(ref _current, value) && value is not null) AppErrors.Guard("Opening " + value.Title, value.Reload); } }

    public ShellViewModel(string db)
    {
        AppErrors.Reported += m => SetupMessage = m;
        if (SettingsOff) _setupMessage = "Settings are switched off in this window (VERA_SETTINGS=none). Start VERA from the Start menu or a new PowerShell window to use the settings from setup.";
        else if (Vera.Setup.SetupPaths.MachineSetupLocked())
            _setupMessage = $"VERA is set up for this whole computer, and that database is for administrators only. Start VERA {(OperatingSystem.IsWindows() ? "with Run as administrator" : "with sudo")} to open it; this window uses your own.";
        W = new Workspace(db);
        foreach (var h in W.Store.Hosts()) Hosts.Add(h);
        Asker = new AskVm(W, s => Current = s);
        Sections = new SectionVm[]
        {
            new DashboardVm(W), Asker, new FindingsVm(W), new AccessVm(W), new ExplorerVm(W), new DiscoveryVm(W),
            new TimelineVm(W), new ReportsVm(W), new HostsVm(W, this)
        };
        Host = Hosts.FirstOrDefault();
        Current = Sections[0];
    }

    public void RefreshHosts()
    {
        var keep = Host?.Id;
        Hosts.Clear();
        foreach (var h in W.Store.Hosts()) Hosts.Add(h);
        Host = Hosts.FirstOrDefault(h => h.Id == keep) ?? Hosts.FirstOrDefault();
    }
}

public abstract class SectionVm(Workspace w) : Vm
{
    protected Workspace W { get; } = w;
    public abstract string Title { get; }
    public abstract void Reload();
}

// ───────────── Dashboard ─────────────
public sealed class DashboardVm(Workspace w) : SectionVm(w)
{
    public override string Title => "Dashboard";
    public int Critical { get; private set; }
    public int High { get; private set; }
    public int Medium { get; private set; }
    public int Low { get; private set; }
    public int Verified { get; private set; }
    public ObservableCollection<FindingRow> Top { get; } = new();
    public ObservableCollection<string> Unclassified { get; } = new();

    public override void Reload()
    {
        var reg = W.Store.LoadRegister();
        var mine = reg.Findings.Where(f => W.HostId is null || f.HostId == W.HostId).ToList();   // the host chosen in the rail
        var open = mine.Where(FindingRegister.IsOpen).Select(f => (f, i: reg.Latest(f.Id))).ToList();
        Critical = open.Count(x => x.i?.Rating == Rating.Critical); High = open.Count(x => x.i?.Rating == Rating.High);
        Medium = open.Count(x => x.i?.Rating == Rating.Medium); Low = open.Count(x => x.i?.Rating == Rating.Low);
        // Verified only: a Closed finding may have been closed because it no longer applies, which is not a fix
        Verified = mine.Count(reg.WasVerified);
        Top.Clear();
        foreach (var x in open.OrderByDescending(x => x.i?.Score).Take(8)) Top.Add(FindingRow.From(x.f, x.i));
        Unclassified.Clear();
        if (W.Scan is { } s)
        {
            var cls = W.Cls;
            foreach (var g in reg.Findings.Where(f => f.HostId == s.Host.Id && f.TargetType == TargetType.Object && cls.Of(f.TargetKey) == Classification.Unclassified)
                                          .GroupBy(f => PathUtil.Parent(f.TargetKey) ?? f.TargetKey).OrderByDescending(g => g.Count()).Take(6))
                Unclassified.Add($"{g.Key}  ·  {g.Count()} finding(s)");
        }
        foreach (var p in new[] { nameof(Critical), nameof(High), nameof(Medium), nameof(Low), nameof(Verified) }) Raise(p);
    }
}

// ───────────── Hosts ─────────────
public sealed class HostsVm : SectionVm
{
    private readonly ShellViewModel _shell;
    public override string Title => "Hosts";
    public ObservableCollection<ScanSummary> Scans { get; } = new();
    private string _bundle = "";
    public string BundlePath { get => _bundle; set => Set(ref _bundle, value); }
    private bool _busy;
    public bool Busy { get => _busy; private set { if (Set(ref _busy, value)) Raise(nameof(Ready)); } }
    public bool Ready => !Busy;
    private string _message = "";
    public string Message { get => _message; set => Set(ref _message, value); }
    public ICommand Import { get; }
    public ICommand ScanHere { get; }

    public HostsVm(Workspace w, ShellViewModel shell) : base(w)
    {
        _shell = shell;
        Import = new Command(_ => Start("Importing…", () =>
        {
            var file = BundlePath.Trim().Trim('"');   // Windows' "Copy as path" adds quotes
            if (file.Length == 0) throw new InvalidOperationException("Enter the path of a .vbundle file first.");
            if (!File.Exists(file)) throw new FileNotFoundException($"No file at {file}");
            var v = Vera.Bundle.ScanBundle.Verify(file);
            if (!v.Ok) throw new InvalidDataException("The bundle failed verification and was not imported: " + string.Join("; ", v.Problems));
            return Vera.Bundle.ScanBundle.Read(file);
        }, "Imported"));
        ScanHere = new Command(_ => Start("Scanning this computer. This can take several minutes; the other pages keep working…", CollectHere, "Scanned"));
    }

    /// <summary>The folders, exclusions and depth chosen in setup, as the command line and the schedule use them.</summary>
    private ScanData CollectHere()
    {
        var c = W.Settings?.Scope;
        var roots = c?.Roots ?? new();
        if (OperatingSystem.IsWindows())
            return new Vera.Collect.Windows.WindowsCollector(new() { Roots = roots.Count > 0 ? roots : new() { @"C:\" }, Exclude = c?.Exclude ?? new(), Depth = c?.Depth, CollectTimeline = c?.Timeline ?? true }).Collect();
        var include = c?.Include is { Count: > 0 } i ? i : roots.Count > 0 ? new() : new List<string> { "/dev/shm" };
        return new Vera.Collect.Linux.LinuxCollector(new() { Roots = roots.Count > 0 ? roots : new() { "/" }, Include = include, Exclude = c?.Exclude ?? new(), Depth = c?.Depth, CollectTimeline = c?.Timeline ?? true }).Collect();
    }

    private void Start(string busy, Func<ScanData> get, string verb)
    {
        if (Busy) return;
        Busy = true;
        Message = busy;
        Workspace.Background(() => Store(get(), verb), m => { Message = m; Busy = false; W.Invalidate(); _shell.RefreshHosts(); Reload(); }, ex => { Message = ex.Message; Busy = false; });
    }

    /// <summary>Saves and analyses through a connection of its own, so the window's connection stays free for the other pages.</summary>
    private string Store(ScanData d, string verb)
    {
        using var s = new VeraStore(W.Store.Path);
        s.SaveScan(d);
        if (W.Settings is { Classification.Count: > 0 } st) Vera.Setup.ClassificationSync.Apply(st, s, d.Host);
        var what = $"{verb} {d.Host.Name}: {d.Objects.Count(o => !o.IsAncestor):N0} objects.";
        if (s.NewerAnalysed(d.Scan) is { } newer) return $"{what} It is older than {newer}, which the findings already reflect, so it is kept for history and changes no finding.";
        var reg = s.LoadRegister();
        var r = Analyzer.Analyze(d, reg, s.Classifications(d.Host.Id), W.Config, W.Baseline, s.Reviews(d.Host.Id)).Applied;
        s.SaveRegister(reg);
        s.MarkAnalysed(d.Scan);
        return $"{what} {r.New.Count} new finding(s), {r.Verified.Count} verified, {r.VerificationFailed.Count} failed verification, {r.Reopened.Count} reopened.{(d.Scan.Elevated ? "" : " VERA was not elevated, so some data could not be read.")}";
    }

    public override void Reload()
    {
        Scans.Clear();
        foreach (var s in W.Store.Scans().OrderByDescending(s => s.Finished)) Scans.Add(s);
    }
}

// ───────────── Explorer ─────────────
public sealed class TreeNode : Vm
{
    public required string Path { get; init; }
    public required string Name { get; init; }
    public required bool IsDir { get; init; }
    public bool Hidden { get; init; }
    public double Opacity => Hidden ? 0.55 : 1;   // dimmed, never invisible: hidden items are what an auditor came for
    public ObservableCollection<TreeNode> Children { get; } = new();
}

public sealed class ExplorerVm(Workspace w) : SectionVm(w)
{
    public override string Title => "Explorer";
    public ObservableCollection<TreeNode> Roots { get; } = new();
    public ObservableCollection<string> Entries { get; } = new();
    private TreeNode? _sel;
    public TreeNode? Selected { get => _sel; set { if (Set(ref _sel, value)) Detail(); } }
    private string _header = "", _owner = "", _mode = "", _cls = "";
    public string Header { get => _header; set => Set(ref _header, value); }
    public string Owner { get => _owner; set => Set(ref _owner, value); }
    public string Mode { get => _mode; set => Set(ref _mode, value); }
    public string ClassificationText { get => _cls; set => Set(ref _cls, value); }
    public bool ExplicitOnly { get; set; }
    public string[] Levels { get; } = Enum.GetNames<Classification>();
    public ICommand Tag => new Command(p =>
    {
        if (Selected is null || W.HostId is null || p is not string level) return;
        W.Store.Classify(new ClassificationTag { HostId = W.HostId, Path = Selected.Path, Level = Enum.Parse<Classification>(level), SetBy = Environment.UserName, SetOn = DateTimeOffset.UtcNow });
        Detail();
    });

    public override void Reload()
    {
        Roots.Clear();
        if (W.Scan is not { } s) return;
        var nodes = new Dictionary<string, TreeNode>(s.Platform == Platform.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var o in s.Objects.Where(o => o.IsDir || o.Depth <= 6).OrderBy(o => o.Path.Length).Take(20000))
        {
            var n = new TreeNode { Path = o.Path, Name = o.Path == "/" ? "/" : o.Name, IsDir = o.IsDir, Hidden = o.IsHidden };
            nodes[o.Path] = n;
            if (o.ParentPath is { } pp && nodes.TryGetValue(pp, out var parent)) parent.Children.Add(n);
            else Roots.Add(n);
        }
    }

    private void Detail()
    {
        Entries.Clear();
        if (Selected is null || W.Scan is not { } s || s.Get(Selected.Path) is not { } o) return;
        var set = s.SetOf(o);
        Header = o.Path;
        Owner = s.Platform == Platform.Linux ? $"{s.NameOf(set.OwnerId)} : {s.NameOf(set.GroupId)}" : s.NameOf(set.OwnerId);
        Mode = s.Platform == Platform.Linux ? Modes.ToString(set.Mode, o.Type, set.HasExtendedAcl) + (o.Capabilities is { } c ? "   " + c : "") : set.Protected ? "inheritance disabled" : "inherits";
        ClassificationText = W.Cls.Of(o.Path).ToString();
        foreach (var e in set.Entries.Where(e => !ExplicitOnly || !e.IsInherited))
            Entries.Add(s.Platform == Platform.Linux ? PosixAccess.Describe(s, e) : $"{e.Kind,-5} {s.NameOf(e.PrincipalId),-38} {FileRights.Describe(e.Bits),-28} {R01BroadWrite.Flags(e.Flags)}");
        foreach (var e in set.DefaultEntries) Entries.Add("default:" + PosixAccess.Describe(s, e));
    }
}

// ───────────── Discovery ─────────────
public sealed class DiscoveryVm(Workspace w) : SectionVm(w)
{
    public override string Title => "Discovery";
    public ObservableCollection<QueryDef> Queries { get; } = new();
    public ObservableCollection<DiscoveryRow> Rows { get; } = new();
    private QueryDef? _q;
    public QueryDef? Query { get => _q; set { if (Set(ref _q, value)) Run(); } }
    private string _summary = "";
    public string Summary { get => _summary; set => Set(ref _summary, value); }

    public override void Reload()
    {
        Queries.Clear();
        if (W.Scan is not { } s) return;
        var lib = Path.Combine(AppContext.BaseDirectory, "config", "discovery-queries.json");
        foreach (var q in (File.Exists(lib) ? DiscoveryEngine.LoadLibrary(lib) : new()).Concat(W.Store.SavedQueries()).Where(q => q.RunsOn(s.Platform))) Queries.Add(q);
        Query = Queries.FirstOrDefault();
    }

    private void Run()
    {
        Rows.Clear();
        if (Query is null || W.Scan is not { } s) return;
        var r = new DiscoveryEngine(s, W.Cls, W.Config).Run(Query);
        foreach (var row in r.Rows) Rows.Add(row);
        Summary = $"{(r.Truncated ? "The first " : "")}{r.Rows.Count:N0} result(s) from {r.Scanned:N0} objects in {r.Milliseconds:N0} ms · equivalent: {Query.Command}";
    }
}

// ───────────── Access ─────────────
public sealed class RightRow
{
    public string Right { get; init; } = "";
    public bool Allowed { get; init; }
    public string Mark => Allowed ? "✓" : "✗";
    public string Reason { get; init; } = "";
    public string Chain { get; init; } = "";
}

public sealed class AccessVm(Workspace w) : SectionVm(w)
{
    public override string Title => "Access";
    public ObservableCollection<Principal> Accounts { get; } = new();
    public ObservableCollection<RightRow> Rights { get; } = new();
    public ObservableCollection<PrincipalAccess> Who { get; } = new();
    public ObservableCollection<string> Notes { get; } = new();
    private Principal? _acct;
    public Principal? Account { get => _acct; set { if (Set(ref _acct, value)) Evaluate(); } }
    private string _path = "";
    public string Path { get => _path; set { if (Set(ref _path, value)) Evaluate(); } }
    private bool _net;
    public bool Network { get => _net; set { if (Set(ref _net, value)) Evaluate(); } }

    public ICommand Keep => new Command(p => Decide(p, ReviewChoice.Keep));
    public ICommand Remove => new Command(p => Decide(p, ReviewChoice.Remove));

    public override void Reload()
    {
        Accounts.Clear();
        if (W.Scan is not { } s) return;
        foreach (var a in new AccessService(s).Accounts().OrderBy(a => a.Name)) Accounts.Add(a);
        Evaluate();
    }

    private void Evaluate()
    {
        Rights.Clear(); Who.Clear(); Notes.Clear();
        if (W.Scan is not { } s || string.IsNullOrWhiteSpace(Path)) return;
        if (s.Get(Path) is null) { Notes.Add("No such file or folder in this scan yet. Type the full path."); return; }
        var svc = new AccessService(s);
        if (Account is not null)
        {
            var r = svc.Evaluate(Account.Id, Path, Network);
            foreach (var x in r.Rights.Values) Rights.Add(new RightRow { Right = x.Right.ToString(), Allowed = x.Allowed, Reason = x.Reason, Chain = string.Join("  →  ", x.Chain) });
            foreach (var n in r.Notes) Notes.Add(n);
        }
        foreach (var p in svc.ObjectView(Path, Network)) Who.Add(p);
    }

    private void Decide(object? p, ReviewChoice choice)
    {
        if (p is not PrincipalAccess pa || W.Scan is not { } s) return;
        var d = new ReviewDecision { Id = Guid.NewGuid().ToString("N")[..12], HostId = s.Host.Id, ScanId = s.Scan.Id, Path = Path, PrincipalId = pa.PrincipalId, Decision = choice, Reviewer = Environment.UserName, DecidedOn = DateTimeOffset.UtcNow };
        W.Store.AddReview(d);
        if (choice == ReviewChoice.Remove)
        {
            var reg = W.Store.LoadRegister();
            reg.RaiseFromReview(s, d, pa.Name, d.DecidedOn);
            W.Store.SaveRegister(reg);
        }
        Notes.Add($"Recorded {choice} for {pa.Name}.");
    }
}

// ───────────── Findings ─────────────
public sealed class FindingRow
{
    public required string Id { get; init; }
    public required string Rule { get; init; }
    public required string Title { get; init; }
    public required string Rating { get; init; }
    public int Score { get; init; }
    public required string Status { get; init; }
    /// <summary>Proved by a re-scan. A finding closed because it no longer applies was not.</summary>
    public bool IsVerified { get; init; }
    public bool IsCritical => Rating.StartsWith("Critical");
    public bool IsHigh => Rating.StartsWith("High");
    public bool IsMedium => Rating.StartsWith("Medium");
    public bool IsLow => Rating.StartsWith("Low");
    public string Owner { get; init; } = "—";
    public string Due { get; init; } = "";
    public static string Words(FindingStatus s) => s switch
    {
        FindingStatus.RemediationPlanned => "Remediation planned",
        FindingStatus.VerificationFailed => "Verification failed",
        FindingStatus.RiskAccepted => "Risk accepted",
        _ => s.ToString()
    };
    public static FindingRow From(Finding f, FindingInstance? i, bool verified = false) => new()
    {
        IsVerified = verified,
        Id = f.Id, Rule = f.RuleId, Title = f.Title, Rating = i?.Rating.ToString() ?? "", Score = i?.Score ?? 0, Status = Words(f.Status),
        Owner = f.Owner ?? "—", Due = f.DueDate?.ToString("yyyy-MM-dd") ?? ""
    };
}

public sealed class FindingsVm(Workspace w) : SectionVm(w)
{
    public override string Title => "Findings";
    public ObservableCollection<FindingRow> Rows { get; } = new();
    public ObservableCollection<string> History { get; } = new();
    public ObservableCollection<KeyValuePair<string, string>> Evidence { get; } = new();
    private FindingRow? _sel;
    public FindingRow? Selected { get => _sel; set { if (Set(ref _sel, value)) Detail(); } }
    private string _rec = "", _fix = "", _filter = "Open", _owner = "", _due = "";
    public string Recommendation { get => _rec; set => Set(ref _rec, value); }
    public string Remediation { get => _fix; set => Set(ref _fix, value); }
    public string Filter { get => _filter; set { if (Set(ref _filter, value)) Reload(); } }
    public string OwnerInput { get => _owner; set => Set(ref _owner, value); }
    public string DueInput { get => _due; set => Set(ref _due, value); }
    public string[] Filters { get; } = { "Open", "All", "Critical", "Verified", "Risk accepted" };
    private string _error = "";
    public string Error { get => _error; set => Set(ref _error, value); }

    public ICommand Plan => new Command(_ => Act(r => r.Plan(Selected!.Id, OwnerInput, DueDate(), Environment.UserName, DateTimeOffset.UtcNow)));
    public ICommand Remediated => new Command(_ => Act(r => r.MarkRemediated(Selected!.Id, Environment.UserName, DateTimeOffset.UtcNow)));
    public ICommand Close => new Command(_ => Act(r => r.Close(Selected!.Id, Environment.UserName, DateTimeOffset.UtcNow)));

    private DateOnly DueDate() => DateOnly.TryParseExact(DueInput.Trim(), "yyyy-MM-dd", out var d) ? d : throw new LifecycleException("Enter the due date as year-month-day, such as 2027-01-31.");

    private void Act(Action<FindingRegister> a)
    {
        if (Selected is null) return;
        try
        {
            var reg = W.Store.LoadRegister();
            a(reg);
            W.Store.SaveRegister(reg);
            Error = "";
            var id = Selected.Id;
            Reload();
            Selected = Rows.FirstOrDefault(r => r.Id == id);
        }
        catch (Exception ex) { Error = ex.Message; }
    }

    public override void Reload()
    {
        Rows.Clear();
        var reg = W.Store.LoadRegister();
        // the host chosen in the rail, like every other page
        foreach (var (f, i) in reg.Findings.Where(f => W.HostId is null || f.HostId == W.HostId).Select(f => (f, reg.Latest(f.Id))).OrderByDescending(x => x.Item2?.Score ?? 0))
        {
            var keep = Filter switch
            {
                "Open" => FindingRegister.IsOpen(f),
                "Critical" => i?.Rating == Rating.Critical && FindingRegister.IsOpen(f),
                "Verified" => reg.WasVerified(f),
                "Risk accepted" => f.Status == FindingStatus.RiskAccepted,
                _ => true
            };
            if (keep) Rows.Add(FindingRow.From(f, i, reg.WasVerified(f)));
        }
    }

    private void Detail()
    {
        History.Clear(); Evidence.Clear(); Recommendation = ""; Remediation = ""; Error = "";
        if (Selected is null) return;
        var reg = W.Store.LoadRegister();
        var i = reg.Latest(Selected.Id);
        if (i is not null)
        {
            foreach (var kv in Json.Read<Dictionary<string, string>>(i.EvidenceJson)) Evidence.Add(kv);
            Recommendation = i.Recommendation;
            Remediation = i.Remediation ?? "";
        }
        foreach (var e in reg.Events.Where(e => e.FindingId == Selected.Id))
            History.Add($"{e.Time:yyyy-MM-dd HH:mm}  {e.Actor}  {(e.From is { } from ? FindingRow.Words(from) + " → " : "")}{FindingRow.Words(e.To)}  {e.Note}");
    }
}

// ───────────── Timeline ─────────────
public sealed class TimelineVm(Workspace w) : SectionVm(w)
{
    public override string Title => "Timeline";
    public ObservableCollection<TimelineEvent> Events { get; } = new();
    public ObservableCollection<string> Readiness { get; } = new();
    private string _path = "";
    public string PathFilter { get => _path; set { if (Set(ref _path, value)) Reload(); } }

    public override void Reload()
    {
        Events.Clear(); Readiness.Clear();
        if (W.Scan is not { } s) return;
        var list = new List<TimelineEvent>(s.Events);
        if (W.Previous is { } b)
        {
            list.AddRange(SnapshotDiff.ToTimeline(b, s, SnapshotDiff.Compare(b, s)));
        }
        var filter = PathFilter.Trim();
        if (filter.Length > 0 && s.Get(filter) is { } o) list.AddRange(SnapshotDiff.Timestamps(s, o));
        foreach (var e in list.Where(e => filter.Length == 0 || (e.Path is { } p && (PathUtil.IsUnderOrEqual(p, filter, s.Platform) || p.Contains(filter, StringComparison.OrdinalIgnoreCase)))).OrderByDescending(e => e.Time).Take(2000)) Events.Add(e);
        var a = s.Host.Audit;
        Readiness.Add($"{(a.Enabled ? "✓" : "✗")}  {(s.Platform == Platform.Linux ? "auditd running" : "File System auditing records Success")}");
        Readiness.Add($"{(a.LogCapacityBytes >= 192L << 20 ? "✓" : "✗")}  log capacity {a.LogCapacityBytes >> 20} MB (192 MB minimum)");
        if (s.Platform == Platform.Linux) Readiness.Add($"{(a.JournalPersistent ? "✓" : "✗")}  journald keeps logs on disk");
    }
}

// ───────────── Reports ─────────────
public sealed class ReportsVm(Workspace w) : SectionVm(w)
{
    public override string Title => "Reports";
    private string _out = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "VERA evidence");
    public string OutputFolder { get => _out; set => Set(ref _out, value); }
    private string _message = "";
    public string Message { get => _message; set => Set(ref _message, value); }
    private bool _busy;
    public bool Ready => !_busy;
    private void Busy(bool on) { _busy = on; Raise(nameof(Ready)); }
    public ICommand Build => new Command(_ =>
    {
        if (_busy) return;
        Busy(true);
        Message = "Building the evidence pack…";
        var folder = OutputFolder.Trim();
        Workspace.Background(() => Write(folder), m => { Message = m; Busy(false); }, ex => { Message = ex.Message; Busy(false); });
    });

    /// <summary>The same pack as vera report: organisation, signature, changes and the scans' bundles, as chosen in setup.</summary>
    private string Write(string folder)
    {
        using var s = new VeraStore(W.Store.Path);
        var scans = s.Hosts().Select(h => s.LatestScan(h.Id)).Where(x => x is not null).Select(x => s.LoadScan(x!)).ToList();
        if (scans.Count == 0) throw new InvalidOperationException("Nothing to report yet: run or import a scan first.");
        var keep = scans.Select(d => d.Scan.Id).ToHashSet();
        var changes = new Dictionary<string, List<DiffItem>>();
        foreach (var d in scans) if (s.PreviousScan(d.Scan.Id) is { } p) { keep.Add(p); changes[d.Host.Name] = SnapshotDiff.Compare(s.LoadScan(p), d); }
        var bundles = W.Settings?.Storage.Bundles is { Length: > 0 } bd && Directory.Exists(bd) ? Directory.GetFiles(bd, "*.vbundle").Where(f => Is(f, keep)).ToArray() : Array.Empty<string>();
        using var signer = W.Settings?.Reports is { Sign: true, SigningKey.Length: > 0 } rs && File.Exists(rs.SigningKey) ? System.Security.Cryptography.ECDsa.Create() : null;
        signer?.ImportFromPem(File.ReadAllText(W.Settings!.Reports.SigningKey));
        var dir = Path.Combine(folder, $"evidence-{DateTime.UtcNow:yyyyMMdd-HHmmss}");
        var files = ReportBuilder.EvidencePack(new ReportInput { Register = s.LoadRegister(), Scans = scans, Tags = s.Classifications(), Reviews = s.Reviews(), Changes = changes, Organisation = W.Settings?.OrganisationForReports ?? "" }, dir, bundles, signer);
        return $"Evidence pack written: {dir} ({files.Count} files, {(signer is null ? "sealed with checksums, not signed" : "signed")}).";
    }
    private static bool Is(string bundle, HashSet<string> scanIds) { try { return scanIds.Contains(Vera.Bundle.ScanBundle.Manifest(bundle).ScanId); } catch (Exception) { return false; } }
    public override void Reload() { }
}

// ───────────── Ask ─────────────
public sealed class RightChip(string name, bool allowed, AskVerdict v) : Vm
{
    public string Name { get; } = name;
    public bool Allowed { get; } = allowed;
    public string Mark => Allowed ? "✓" : "✗";
    public AskVerdict Verdict { get; } = v;
    private bool _selected;
    public bool Selected { get => _selected; set => Set(ref _selected, value); }
}

public sealed class AskBlockVm
{
    public string Title { get; init; } = "";
    public string[] Columns { get; init; } = Array.Empty<string>();
    public List<string[]> Rows { get; init; } = new();
    public bool IsKeyValue => Columns.All(c => c.Length == 0);
    public string? Note { get; init; }
    public string? Command { get; init; }
    public bool HasNote => Note is not null;
    public bool HasCommand => Command is not null;
}

/// <summary>One question and the engine's answer, as the Ask page shows it.</summary>
public sealed class AnswerVm : Vm
{
    public string Question { get; }
    public string Understood { get; }
    public string Corrections { get; }
    public bool HasCorrections => Corrections.Length > 0;
    public string Headline { get; }
    public string? Verdict { get; }
    public string VerdictText => Verdict?.ToUpperInvariant() ?? "";
    public bool HasVerdict => Verdict is not null;
    public bool IsYes => Verdict == "yes";
    public bool IsNo => Verdict == "no";
    public bool IsPartly => Verdict == "partly";
    public bool HasRights => Rights.Count > 0;
    public bool HasRelated => Related.Count > 0;
    public ObservableCollection<RightChip> Rights { get; } = new();
    public ObservableCollection<string> Chain { get; } = new();
    private string _reason = "";
    public string Reason { get => _reason; private set => Set(ref _reason, value); }
    public List<AskBlockVm> Blocks { get; }
    public List<FindingRow> Related { get; }
    public List<string> FollowUps { get; }
    public string Timing { get; }
    public ICommand PickRight { get; }

    public AnswerVm(AskAnswer a, FindingRegister reg)
    {
        Question = a.Question;
        Understood = "Understood: " + a.Understood;
        Corrections = string.Join("   ·   ", a.Intent.Corrections);
        // the verdict is already shown beside the headline: "YES  Yes. John can…" reads twice
        Headline = a.Verdict is { Length: > 0 } v && a.Headline.StartsWith(v + ". ", StringComparison.OrdinalIgnoreCase) ? a.Headline[(v.Length + 2)..] : a.Headline;
        Verdict = a.Verdict;
        foreach (var r in a.Rights) Rights.Add(new RightChip(r.Right switch { Right.ChangePermissions => "Change permissions", Right.TakeOwnership => "Take ownership", _ => r.Right.ToString() }, r.Allowed, r));
        PickRight = new Command(p => { if (p is RightChip c) Show(c); });
        var first = Rights.FirstOrDefault(c => c.Verdict.Right == (a.Intent.Right ?? Right.Read)) ?? Rights.FirstOrDefault();
        if (first is not null) Show(first);
        Blocks = a.Blocks.Where(b => b.Title != "Why").Select(b => new AskBlockVm { Title = b.Title, Columns = b.Columns.ToArray(), Rows = b.Rows.Select(r => r.ToArray()).ToList(), Note = b.Note, Command = b.Command }).ToList();
        Related = a.Intent.Kind is AskKind.Findings or AskKind.Finding ? new() : a.FindingIds.Take(6).Select(id => FindingRow.From(reg.Get(id)!, reg.Latest(id))).ToList();
        FollowUps = a.FollowUps;
        Timing = $"Answered by the engine in {a.Milliseconds:N1} ms · {a.Key}";
    }

    private void Show(RightChip c)
    {
        foreach (var r in Rights) r.Selected = r == c;
        Chain.Clear();
        foreach (var s in c.Verdict.Chain) Chain.Add(s);
        Reason = c.Verdict.Reason + (c.Verdict.DecidingPath is { } dp ? $"  (decided at {dp})" : "");
    }
}

public sealed class AskVm : SectionVm
{
    public override string Title => "Ask VERA";
    public ObservableCollection<AnswerVm> Thread { get; } = new();
    public ObservableCollection<string> Examples { get; } = new();
    private string _question = "";
    public string Question { get => _question; set => Set(ref _question, value); }
    public bool IsEmpty => Thread.Count == 0;
    public ICommand AskCommand { get; }
    public ICommand AskThis { get; }
    public ICommand Clear { get; }
    /// <summary>Raised after an answer is added, so the view can scroll to it.</summary>
    public event Action<AnswerVm>? Answered;

    private AskContext? _ctx;
    private string? _ctxHost;
    private readonly Action<SectionVm>? _show;

    public AskVm(Workspace w, Action<SectionVm>? show = null) : base(w)
    {
        _show = show;
        AskCommand = new Command(_ => Ask(Question));
        AskThis = new Command(p => { if (p is string q) Ask(q); });
        Clear = new Command(_ => { Thread.Clear(); Raise(nameof(IsEmpty)); });
    }

    private AskContext? Ctx()
    {
        if (W.Scan is not { } d) return null;
        if (_ctx is not null && _ctxHost == d.Scan.Id) return _ctx;
        var lib = Path.Combine(AppContext.BaseDirectory, "config", "discovery-queries.json");
        _ctx = new AskContext
        {
            D = d, Previous = W.Previous, Register = W.Store.LoadRegister(), Cls = W.Cls, Cfg = W.Config,
            Queries = File.Exists(lib) ? DiscoveryEngine.LoadLibrary(lib) : new()
        };
        _ctxHost = d.Scan.Id;
        return _ctx;
    }

    public void Ask(string q)
    {
        if (string.IsNullOrWhiteSpace(q) || Ctx() is not { } c) return;
        c.Register = W.Store.LoadRegister();   // a plan or closure made on another page since the last question counts
        var a = new AnswerVm(Vera.Engine.Ask.Run(c, q.Trim()), c.Register);
        Thread.Add(a);
        Question = "";
        Raise(nameof(IsEmpty));
        _show?.Invoke(this);
        Answered?.Invoke(a);
    }

    public override void Reload()
    {
        _ctx = null;
        Examples.Clear();
        if (Ctx() is { } c) foreach (var e in Vera.Engine.Ask.Examples(c)) Examples.Add(e);
    }
}
