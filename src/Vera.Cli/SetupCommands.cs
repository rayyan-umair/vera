using Vera.Ai;
using Vera.Core;
using Vera.Data;
using Vera.Engine;
using Vera.Integrations;
using Vera.Setup;

namespace Vera.Cli;

/// <summary>vera setup, notify, explain and run-scheduled: everything that reads the settings file.</summary>
public static class SetupCommands
{
    public static int Setup(Args a)
    {
        if (a.Get("apply") is { } file) return Unattended(a, file);
        if (a.Has("show")) return Show(a);
        if (a.Get("export") is { } exp)
        {
            var found = VeraSettings.Find(a.Get("settings")) ?? throw new InvalidOperationException("No settings yet. Run vera setup first.");
            File.WriteAllText(exp, found.settings.ToJson());
            Ui.Done($"Exported to {exp} (no secrets)");
            return 0;
        }

        using var server = new WizardServer(a.Get("settings") is { } sp && sp != "none" ? sp : null, a.Int("port") ?? 0).Start();
        Console.WriteLine($"{Ui.Brand("VERA setup")} is open at\n\n  {server.Url}\n");
        if (!SetupPaths.Elevated)
            Ui.Warn($"Not running as {(OperatingSystem.IsWindows() ? "administrator" : "root")}: settings are saved for {Environment.UserName} only. For a server, run setup elevated.");
        if (a.Has("no-browser") || !WizardServer.OpenBrowser(server.Url))
        {
            Console.WriteLine("Open that address in a browser on this computer.");
            if (!OperatingSystem.IsWindows())
                Console.WriteLine($"{Ui.Dim}On a server without a desktop, forward the port from your own computer first:\n  ssh -L {server.Port}:127.0.0.1:{server.Port} {Environment.UserName}@{Environment.MachineName}\nthen open the address there. (Use --port N to keep the same port.){Ui.Reset}");
        }
        server.Applied += r => { foreach (var x in r) (x.Ok ? (Action<string>)Ui.Done : Ui.Error)($"{x.Title}: {x.Message}"); };
        Console.WriteLine($"{Ui.Dim}Waiting. Press Ctrl+C to stop; the page stops this program when you close setup.{Ui.Reset}");
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; server.Stop(); };
        server.Completion.GetAwaiter().GetResult();
        Ui.Done("Setup closed");
        return 0;
    }

    /// <summary>vera setup --apply FILE: the same checks and steps as the wizard, for scripts and fleet rollout.</summary>
    private static int Unattended(Args a, string file)
    {
        var s = VeraSettings.Load(file);
        var secrets = new Dictionary<string, string>();
        foreach (var kv in a.All("secret"))
        {
            var i = kv.IndexOf('=');
            if (i < 1) throw new ArgumentException("--secret name=value");
            secrets[kv[..i]] = kv[(i + 1)..];
        }
        var store = new SecretStore(SetupPaths.ConfigDirFor(SetupPaths.Scope), SetupPaths.Scope == "machine");
        var issues = Validator.Check(s, n => secrets.ContainsKey(n) || store.Has(n), OperatingSystem.IsWindows());
        foreach (var i in issues) (i.Error ? (Action<string>)Ui.Error : Ui.Warn)($"{i.Step}: {i.Message}");
        if (issues.Any(i => i.Error)) return 2;
        // secrets given as VERA_SECRET_* stay in the environment; only --secret values are stored
        var failed = false;
        foreach (var r in new SetupApplier(s, secrets, SetupPaths.Scope).Run())
        {
            failed |= !r.Ok;
            (r.Ok ? (Action<string>)Ui.Done : Ui.Error)($"{r.Title}: {r.Message}");
            if (r.Command is not null) Console.WriteLine("  " + r.Command);
        }
        return failed ? 1 : 0;
    }

    private static int Show(Args a)
    {
        var found = VeraSettings.Find(a.Get("settings"));
        if (found is null) { Console.WriteLine("No settings yet. Run: vera setup"); return 0; }
        var (s, path) = found.Value;
        var store = SecretStore.Beside(path);
        Console.WriteLine($"{Ui.Bold("Settings")} {path}{(s.SavedOn is { } t ? $"  {Ui.Dim}saved {t:yyyy-MM-dd HH:mm} UTC by {s.SavedBy}{Ui.Reset}" : "")}\n");
        void Row(string k, string v) => Console.WriteLine($"  {k,-18} {v}");
        Row("Organisation", $"{s.Organization.Name}{(s.Organization.Department.Length > 0 ? " · " + s.Organization.Department : "")}");
        Row("Mode", s.Mode == "workstation" ? $"this computer and {s.Scope.Remote.Count} server(s)" : "this computer");
        Row("Database", s.Storage.Database);
        Row("Scan", s.Scope.Roots.Count > 0 ? string.Join(", ", s.Scope.Roots) : "whole system");
        Row("Classified", $"{s.Classification.Count} folder(s)");
        Row("AI", s.Ai.Enabled ? $"{s.Ai.Provider} · {s.Ai.Model} · key {(store.Has("ai.apiKey") ? "stored" : "from " + s.Ai.ApiKeyEnv)}" : "off");
        foreach (var i in s.Integrations) Row("Integration", $"{i.Name} ({i.Kind}){(i.Enabled ? "" : " paused")}{(i.Secret is { } n && !store.Has(n) && i.Kind is not (IntegrationKind.Slack or IntegrationKind.Teams or IntegrationKind.Syslog) ? " · no secret stored" : "")}");
        Row("Evidence", s.Reports.Sign ? $"signed with {s.Reports.SigningKey}" : "unsigned");
        Row("Schedule", s.Schedule.Enabled ? Schedule.Describe(s.Schedule) : "off");
        return 0;
    }

    public static int Notify(Args a, VeraSettings? s, string? path)
    {
        if (s is null || path is null) throw new InvalidOperationException("No settings yet. Run vera setup and add an integration.");
        var store = SecretStore.Beside(path);
        var list = s.Integrations.Where(i => a.Get("name") is not { } n || i.Name.Equals(n, StringComparison.OrdinalIgnoreCase)).ToList();
        if (list.Count == 0) { Console.WriteLine("No integrations configured."); return 0; }
        using var http = s.Network.CreateClient();
        var n2 = new Notifier(list, store.Get, http);
        var bad = 0;
        foreach (var i in list)
        {
            var r = n2.TestAsync(i).GetAwaiter().GetResult();
            if (r.Ok) Ui.Done($"{i.Name}: {r.Message} ({r.Milliseconds:N0} ms)"); else { Ui.Error($"{i.Name}: {r.Message}"); bad++; }
        }
        return bad == 0 ? 0 : 1;
    }

    /// <summary>Sends analysis results to every integration. Failures are reported, never fatal.</summary>
    public static void Send(VeraSettings? s, string? path, FindingRegister reg, FindingRegister.ApplyResult applied, ScanData d)
    {
        if (s is null || path is null || !s.Integrations.Any(i => i.Enabled)) return;
        var events = Events.From(reg, applied, d, s, scanCompleted: true);
        try
        {
            using var http = s.Network.CreateClient();
            foreach (var r in new Notifier(s.Integrations, SecretStore.Beside(path).Get, http).SendAsync(events).GetAwaiter().GetResult())
                if (r.Ok) Ui.Note($"{r.Name}: {r.Message}"); else Ui.Warn($"{r.Name}: {r.Message}");
        }
        catch (Exception ex) { Ui.Warn($"Notifications not sent: {ex.Message}"); }
    }

    public static int Explain(Args a, VeraStore store, VeraSettings? s, string? path)
    {
        var ai = s?.Ai ?? throw new InvalidOperationException("The AI assistant is not set up. Run vera setup and turn it on.");
        if (!ai.Enabled) throw new InvalidOperationException("The AI assistant is off. Turn it on in vera setup.");
        var use = a.Get("use") ?? "explain";
        if (!ai.Uses.Contains(use)) throw new InvalidOperationException($"Setup does not allow the assistant to be used for '{use}'.");
        ai.ApiKey = path is null ? null : SecretStore.Beside(path).Get("ai.apiKey");
        var reg = store.LoadRegister();
        using var http = s!.Network.CreateClient();
        http.Timeout = TimeSpan.FromSeconds(ai.TimeoutSeconds);
        var ex = new Explainer(ai, http);
        string text;
        if (use == "summary")
        {
            var open = reg.Findings.Where(FindingRegister.IsOpen).Select(f => (f, i: reg.Latest(f.Id)))
                .OrderByDescending(x => x.i?.Score ?? 0).Take(25).Select(x => new { x.f.Id, x.f.Title, Rating = x.i?.Rating.ToString(), x.i?.Score, Status = x.f.Status.ToString() }).ToList();
            var red = new Redactor();
            // the titles name accounts and folders of every host: each one's latest scan says which words those are
            foreach (var h in store.Hosts()) if (store.LatestScan(h.Id) is { } sid) red.Add(store.LoadScan(sid)); else red.Know(h.Name, "HOST");
            text = ex.ExplainAsync(Explainer.SummaryTask, new { organisation = "[ORG]", findings = open }, red).GetAwaiter().GetResult();
        }
        else
        {
            var f = reg.Get(a.Positional(0) ?? throw new ArgumentException("vera explain F-0001  (or --use summary)")) ?? throw new KeyNotFoundException("No such finding");
            var i = reg.Latest(f.Id);
            var scanId = i?.ScanId ?? throw new InvalidOperationException("The finding has no analysed instance yet");
            var d = store.LoadScan(scanId);
            var evidence = new { f.Id, f.RuleId, f.Title, Target = f.TargetKey, Rating = i.Rating.ToString(), i.Score, i.Impact, i.Likelihood, Classification = i.Classification.ToString(), Evidence = Json.Read<Dictionary<string, string>>(i.EvidenceJson), i.Recommendation };
            text = ex.ExplainAsync(Explainer.ExplainFindingTask, evidence, Redactor.For(d)).GetAwaiter().GetResult();
        }
        Console.WriteLine(text);
        return 0;
    }
}
