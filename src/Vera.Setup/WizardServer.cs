using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Vera.Ai;
using Vera.Core;
using Vera.Integrations;

namespace Vera.Setup;

/// <summary>
/// The setup wizard: one page served on the loopback address only, to the browser on this computer.
/// Every request must carry a random token from the URL, the Host header must be the loopback address
/// (which defeats DNS rebinding), and secrets are posted to this process and never kept in the browser.
/// It stops after Apply, on Close, or after 60 idle minutes.
/// </summary>
public sealed class WizardServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly string _token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
    private readonly CancellationTokenSource _stop = new();
    private readonly string? _settingsPath;
    private DateTime _lastSeen = DateTime.UtcNow;
    public int Port { get; }
    public string Url => $"http://127.0.0.1:{Port}/?t={_token}";
    public event Action<List<ActionResult>>? Applied;
    public Task Completion { get; private set; } = Task.CompletedTask;

    public WizardServer(string? settingsPath = null, int port = 0)
    {
        _settingsPath = settingsPath == "none" ? null : settingsPath ?? SetupPaths.Locate();
        _listener = new TcpListener(IPAddress.Loopback, port);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
    }

    public WizardServer Start()
    {
        Completion = Task.Run(AcceptLoop);
        _ = Task.Run(async () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromMinutes(1), _stop.Token).ContinueWith(_ => { });
                if (DateTime.UtcNow - _lastSeen > TimeSpan.FromMinutes(60)) Stop();
            }
        });
        return this;
    }

    public void Stop() { if (!_stop.IsCancellationRequested) { _stop.Cancel(); _listener.Stop(); } }
    public void Dispose() => Stop();

    private async Task AcceptLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient c;
            try { c = await _listener.AcceptTcpClientAsync(_stop.Token); }
            catch (Exception) when (_stop.IsCancellationRequested) { return; }
            catch (SocketException) { continue; }
            _ = Task.Run(() => Handle(c));
        }
    }

    // ───────────── HTTP, just enough of it ─────────────
    private sealed record Request(string Method, string Path, Dictionary<string, string> Query, Dictionary<string, string> Headers, string Body);

    private async Task Handle(TcpClient client)
    {
        using var _ = client;
        client.ReceiveTimeout = 30000;
        var stream = client.GetStream();
        Request? req;
        try { req = await Read(stream); }
        catch (Exception) { return; }
        if (req is null) return;
        _lastSeen = DateTime.UtcNow;
        int status; string type; byte[] body;
        try { (status, type, body) = await Route(req); }
        catch (Exception ex) { (status, type, body) = (500, "application/json", Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { error = ex.Message }))); }
        var head = new StringBuilder();
        head.Append($"HTTP/1.1 {status} {(status == 200 ? "OK" : status == 403 ? "Forbidden" : status == 404 ? "Not Found" : "Error")}\r\n");
        head.Append($"Content-Type: {type}\r\nContent-Length: {body.Length}\r\nConnection: close\r\nCache-Control: no-store\r\n");
        head.Append("X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n");
        head.Append("Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'\r\n\r\n");
        try
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(head.ToString()));
            await stream.WriteAsync(body);
        }
        catch (IOException) { }
    }

    private static async Task<Request?> Read(NetworkStream s)
    {
        var buf = new MemoryStream();
        var one = new byte[8192];
        int headerEnd = -1;
        while (headerEnd < 0)
        {
            var n = await s.ReadAsync(one);
            if (n == 0) return null;
            buf.Write(one, 0, n);
            if (buf.Length > 64 * 1024) return null;
            headerEnd = IndexOf(buf.GetBuffer(), (int)buf.Length, "\r\n\r\n"u8);
        }
        var all = buf.ToArray();
        var lines = Encoding.ASCII.GetString(all, 0, headerEnd).Split("\r\n");
        var first = lines[0].Split(' ');
        if (first.Length < 2) return null;
        var headers = lines.Skip(1).Select(l => l.Split(':', 2)).Where(p => p.Length == 2).GroupBy(p => p[0].Trim().ToLowerInvariant()).ToDictionary(g => g.Key, g => g.First()[1].Trim());
        var len = headers.TryGetValue("content-length", out var cl) && int.TryParse(cl, out var l) ? l : 0;
        if (len > 4 * 1024 * 1024) return null;
        var body = new MemoryStream();
        body.Write(all, headerEnd + 4, all.Length - headerEnd - 4);
        while (body.Length < len)
        {
            var n = await s.ReadAsync(one);
            if (n == 0) break;
            body.Write(one, 0, n);
        }
        var target = first[1];
        var q = target.IndexOf('?');
        var path = q < 0 ? target : target[..q];
        var query = q < 0 ? new Dictionary<string, string>() : target[(q + 1)..].Split('&').Select(p => p.Split('=', 2)).Where(p => p.Length == 2).GroupBy(p => p[0]).ToDictionary(g => g.Key, g => Uri.UnescapeDataString(g.First()[1]));
        return new Request(first[0], path, query, headers, Encoding.UTF8.GetString(body.ToArray()));
    }

    private static int IndexOf(byte[] hay, int len, ReadOnlySpan<byte> needle) => hay.AsSpan(0, len).IndexOf(needle);

    private bool HostOk(Request r) => r.Headers.TryGetValue("host", out var h) && (h == $"127.0.0.1:{Port}" || h == $"localhost:{Port}");
    private bool TokenOk(string? t) => t is not null && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(t), Encoding.ASCII.GetBytes(_token));

    private static (int, string, byte[]) JsonOut(object o, int status = 200) => (status, "application/json; charset=utf-8", Encoding.UTF8.GetBytes(JsonSerializer.Serialize(o, VeraSettings.Options)));

    private async Task<(int, string, byte[])> Route(Request r)
    {
        if (!HostOk(r)) return (403, "text/plain", "Forbidden"u8.ToArray());
        if (r.Method == "GET" && r.Path == "/")
        {
            if (!TokenOk(r.Query.GetValueOrDefault("t"))) return (403, "text/html; charset=utf-8", Encoding.UTF8.GetBytes("<p style='font:15px system-ui;margin:40px'>This setup link has expired or is incomplete. Run <b>vera setup</b> again for a new one.</p>"));
            return (200, "text/html; charset=utf-8", Page());
        }
        if (r.Method == "GET" && r.Path == "/favicon.ico") return (404, "text/plain", Array.Empty<byte>());
        if (!r.Path.StartsWith("/api/") || r.Method != "POST") return (404, "text/plain", "Not found"u8.ToArray());
        if (!TokenOk(r.Headers.GetValueOrDefault("x-vera-token"))) return (403, "application/json", "{\"error\":\"bad token\"}"u8.ToArray());
        if (r.Headers.TryGetValue("origin", out var origin) && origin != $"http://127.0.0.1:{Port}" && origin != $"http://localhost:{Port}") return (403, "application/json", "{\"error\":\"origin\"}"u8.ToArray());

        var j = r.Body.Length == 0 ? new JsonObject() : JsonNode.Parse(r.Body)!.AsObject();
        VeraSettings S() => j["settings"].Deserialize<VeraSettings>(VeraSettings.Options) ?? new VeraSettings();
        Dictionary<string, string> Secrets() => j["secrets"].Deserialize<Dictionary<string, string>>() ?? new();

        switch (r.Path)
        {
            case "/api/state":
                return JsonOut(State());
            case "/api/validate":
                {
                    var secrets = Secrets();
                    var store = StoreFor();
                    return JsonOut(Validator.Check(S(), n => secrets.GetValueOrDefault(n) is { Length: > 0 } || store.Has(n), OperatingSystem.IsWindows()));
                }
            case "/api/check-path":
                return JsonOut(PathCheck.Of(j["path"]?.GetValue<string>() ?? "", j["directory"]?.GetValue<bool>() ?? true));
            case "/api/redact":
                {
                    var red = new Redactor().Know(Environment.MachineName, "HOST").Know(Environment.UserName, "USER");
                    foreach (var n in (j["names"]?.AsArray() ?? new JsonArray()).Select(x => x?.GetValue<string>()).Where(x => x is { Length: > 1 })) red.Know(n!, "USER");
                    return JsonOut(new { text = red.Redact(j["text"]?.GetValue<string>() ?? "") });
                }
            case "/api/test/ai":
                {
                    var s = S();
                    var o = s.Ai;
                    o.ApiKey = Secrets().GetValueOrDefault("ai.apiKey") is { Length: > 0 } k ? k : StoreFor().Get("ai.apiKey");
                    using var http = s.Network.CreateClient();
                    http.Timeout = TimeSpan.FromSeconds(Math.Min(o.TimeoutSeconds, 45));
                    try
                    {
                        var (reply, ms) = await new Explainer(o, http).PingAsync();
                        return JsonOut(new { ok = true, message = $"Connected in {ms:N0} ms. The model replied: {(reply.Length > 60 ? reply[..60] + "…" : reply)}" });
                    }
                    catch (Exception ex) { return JsonOut(new { ok = false, message = Friendly.Describe(ex) }); }
                }
            case "/api/test/integration":
                {
                    var s = S();
                    var i = j["integration"].Deserialize<IntegrationOptions>(VeraSettings.Options)!;
                    var entered = Secrets();
                    var store = StoreFor();
                    using var http = s.Network.CreateClient();
                    var res = await new Notifier(new[] { i }, n => entered.GetValueOrDefault(n) is { Length: > 0 } v ? v : store.Get(n), http).TestAsync(i);
                    return JsonOut(new { ok = res.Ok, message = res.Ok ? $"{res.Message} ({res.Milliseconds:N0} ms)" : res.Message });
                }
            case "/api/plan":
                {
                    var s = S();
                    var a = new SetupApplier(s, Secrets(), SetupPaths.Scope);
                    return JsonOut(new { actions = a.Plan(), settingsPath = a.SettingsPath, preview = Preview(s, a.SettingsPath) });
                }
            case "/api/apply":
                {
                    var s = S();
                    var secrets = Secrets();
                    var store = StoreFor();
                    var issues = Validator.Check(s, n => secrets.GetValueOrDefault(n) is { Length: > 0 } || store.Has(n), OperatingSystem.IsWindows());
                    if (issues.Any(i => i.Error)) return JsonOut(new { ok = false, issues });
                    var results = new SetupApplier(s, secrets, SetupPaths.Scope).Run();
                    Applied?.Invoke(results);
                    return JsonOut(new { ok = results.All(x => x.Ok), results, next = NextSteps(s) });
                }
            case "/api/export":
                {
                    var s = S();
                    s.SavedOn = DateTimeOffset.UtcNow; s.SavedBy = Environment.UserName;
                    return JsonOut(new { text = s.ToJson(), name = $"vera-setup-{Environment.MachineName.ToLowerInvariant()}.json" });
                }
            case "/api/import":
                try { return JsonOut(new { ok = true, settings = VeraSettings.FromJson(j["text"]?.GetValue<string>() ?? "") }); }
                catch (JsonException ex) { return JsonOut(new { ok = false, message = "Not a VERA setup file: " + ex.Message }); }
            case "/api/close":
                _ = Task.Delay(300).ContinueWith(_ => Stop());
                return JsonOut(new { ok = true });
            default:
                return (404, "application/json", "{\"error\":\"unknown\"}"u8.ToArray());
        }
    }

    private SecretStore StoreFor()
    {
        var dir = _settingsPath is null ? SetupPaths.ConfigDirFor(SetupPaths.Scope) : Path.GetDirectoryName(Path.GetFullPath(_settingsPath))!;
        return new SecretStore(dir, dir.StartsWith(SetupPaths.MachineDir, StringComparison.OrdinalIgnoreCase));
    }

    private object State()
    {
        VeraSettings? existing = null;
        string? error = null;
        if (_settingsPath is not null)
            try { existing = VeraSettings.Load(_settingsPath); }
            catch (Exception ex) when (ex is JsonException or IOException or InvalidDataException) { error = $"The existing settings could not be read ({ex.Message}); starting from defaults."; }
        var env = Environment2.Detect(_settingsPath);
        return new { environment = env, settings = existing ?? Defaults(env), existing = existing is not null, error };
    }

    public static VeraSettings Defaults(Environment2 env)
    {
        var s = new VeraSettings
        {
            Storage = env.DefaultStorage,
            Organization = new OrganizationSettings { PreparedBy = Environment.UserName, TimeZone = env.TimeZone },
            Reports = new ReportSettings { Sign = true, SigningKey = env.DefaultKey }
        };
        if (env.Platform == "Linux") s.Scope.Include.Add("/dev/shm");
        s.Policy.DormantDays = env.Policy.DormantDays;
        s.Policy.ReviewMaxAgeDays = env.Policy.ReviewMaxAgeDays;
        s.Policy.PrivilegedThreshold = env.Policy.PrivilegedThreshold;
        return s;
    }

    private static object Preview(VeraSettings s, string settingsPath)
    {
        var vera = SetupPaths.VeraExecutable() ?? (OperatingSystem.IsWindows() ? @"C:\Program Files\VERA\vera.exe" : "/usr/local/bin/vera");
        string? sched = null;
        if (s.Schedule.Enabled)
            sched = OperatingSystem.IsWindows()
                ? "schtasks.exe " + string.Join(' ', Schedule.SchtasksCreate(s.Schedule, vera, settingsPath).Select(x => x.Contains(' ') ? $"\"{x.Replace("\"", "\\\"")}\"" : x))
                : string.Join("\n\n", new[] { "# /etc/systemd/system/vera-scan.service", Schedule.SystemdUnits(s.Schedule, vera, settingsPath).service, "# /etc/systemd/system/vera-scan.timer", Schedule.SystemdUnits(s.Schedule, vera, settingsPath).timer });
        return new { settings = s.ToJson(), schedule = sched };
    }

    private static List<string> NextSteps(VeraSettings s)
    {
        var v = OperatingSystem.IsWindows() ? @".\vera.exe" : "sudo vera";
        var steps = new List<string> { $"{v} scan            # first scan with these settings" };
        if (s.Mode == "workstation" && s.Scope.Remote.Count > 0) steps.Add($"{v} run-scheduled   # this computer and every server, once, now");
        steps.Add($"{v} findings        # what it found");
        if (s.Integrations.Count > 0) steps.Add($"{v} notify --test   # one test message to every integration");
        if (s.Ai.Enabled) steps.Add($"{v} explain F-0001  # an AI explanation of a finding");
        return steps;
    }

    private static byte[]? _page;
    private static byte[] Page()
    {
        if (_page is not null) return _page;
        using var st = typeof(WizardServer).Assembly.GetManifestResourceStream("wizard.html") ?? throw new InvalidOperationException("wizard.html is missing from the build");
        using var ms = new MemoryStream();
        st.CopyTo(ms);
        return _page = ms.ToArray();
    }

    /// <summary>Opens the default browser; returns false where there is none (a server over SSH).</summary>
    public static bool OpenBrowser(string url)
    {
        try
        {
            if (OperatingSystem.IsWindows()) { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true }); return true; }
            if (OperatingSystem.IsMacOS()) { System.Diagnostics.Process.Start("open", url); return true; }
            if (Environment.GetEnvironmentVariable("DISPLAY") is null && Environment.GetEnvironmentVariable("WAYLAND_DISPLAY") is null) return false;
            var psi = new System.Diagnostics.ProcessStartInfo("xdg-open") { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true };
            psi.ArgumentList.Add(url);
            // a root shell often cannot reach the desktop user's browser
            return System.Diagnostics.Process.Start(psi) is not null;
        }
        catch (Exception) { return false; }
    }
}
