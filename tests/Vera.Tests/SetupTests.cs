using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vera.Core;
using Vera.Engine;
using Vera.Integrations;
using Vera.Setup;

namespace Vera.Tests;

/// <summary>A loopback HTTP server that records requests and answers from a script, for integration tests.</summary>
public sealed class Capture : IDisposable
{
    public sealed record Req(string Method, string Path, Dictionary<string, string> Headers, string Body);
    private readonly TcpListener _l = new(IPAddress.Loopback, 0);
    private readonly Func<Req, (int, string)> _answer;
    public List<Req> Seen { get; } = new();
    public string Url => $"http://127.0.0.1:{((IPEndPoint)_l.LocalEndpoint).Port}";

    public Capture(Func<Req, (int, string)>? answer = null)
    {
        _answer = answer ?? (_ => (200, "{\"ok\":true}"));
        _l.Start();
        _ = Task.Run(Loop);
    }

    private async Task Loop()
    {
        while (true)
        {
            TcpClient c;
            try { c = await _l.AcceptTcpClientAsync(); } catch (Exception) { return; }
            using (c)
            {
                var s = c.GetStream();
                var buf = new List<byte>();
                var one = new byte[4096];
                int end;
                while ((end = IndexOf(buf, "\r\n\r\n"u8.ToArray())) < 0) { var n = await s.ReadAsync(one); if (n == 0) break; buf.AddRange(one[..n]); }
                if (end < 0) continue;
                var head = Encoding.ASCII.GetString(buf.ToArray(), 0, end).Split("\r\n");
                var h = head.Skip(1).Select(x => x.Split(':', 2)).Where(p => p.Length == 2).ToDictionary(p => p[0].Trim().ToLowerInvariant(), p => p[1].Trim());
                var len = h.TryGetValue("content-length", out var cl) ? int.Parse(cl) : 0;
                var body = buf.Skip(end + 4).ToList();
                while (body.Count < len) { var n = await s.ReadAsync(one); if (n == 0) break; body.AddRange(one[..n]); }
                var parts = head[0].Split(' ');
                var req = new Req(parts[0], parts[1], h, Encoding.UTF8.GetString(body.ToArray()));
                lock (Seen) Seen.Add(req);
                var (code, text) = _answer(req);
                var bytes = Encoding.UTF8.GetBytes(text);
                await s.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n"));
                await s.WriteAsync(bytes);
            }
        }
    }

    private static int IndexOf(List<byte> hay, byte[] n)
    {
        for (var i = 0; i + n.Length <= hay.Count; i++)
        {
            var ok = true;
            for (var j = 0; j < n.Length && ok; j++) ok = hay[i + j] == n[j];
            if (ok) return i;
        }
        return -1;
    }

    public void Dispose() => _l.Stop();
}

public static class SetupTests
{
    private static VeraSettings Valid()
    {
        var dir = Path.Combine(Path.GetTempPath(), "vera-set-" + Guid.NewGuid().ToString("N")[..8]);
        return new VeraSettings
        {
            Organization = new() { Name = "Northwind", PreparedBy = "Ryan", Email = "sec@northwind.example" },
            Storage = new() { Database = Path.Combine(dir, "vera.db"), Evidence = Path.Combine(dir, "evidence"), Bundles = Path.Combine(dir, "bundles") },
            Reports = new() { Sign = false }
        };
    }

    private static List<Issue> Check(VeraSettings s, params string[] secrets) => Validator.Check(s, n => secrets.Contains(n), OperatingSystem.IsWindows());

    [Test]
    public static void Settings_round_trip_with_enums_and_defaults()
    {
        var s = Valid();
        s.Classification.Add(new ClassifiedPath { Path = "/srv/finance", Level = Classification.Restricted, Owner = "cfo@x.example" });
        s.Integrations.Add(new IntegrationOptions { Kind = IntegrationKind.Jira, Name = "Jira", MinRating = Rating.Critical });
        s.Schedule = new() { Enabled = true, Day = DayOfWeek.Friday };
        var json = s.ToJson();
        Assert.Contains("\"level\": \"Restricted\"", json);
        Assert.Contains("\"kind\": \"Jira\"", json);
        Assert.Contains("\"day\": \"Friday\"", json);
        var back = VeraSettings.FromJson(json);
        Assert.Equal(Classification.Restricted, back.Classification[0].Level);
        Assert.Equal(Rating.Critical, back.Integrations[0].MinRating);
        Assert.Equal(DayOfWeek.Friday, back.Schedule.Day);
        Assert.False(json.Contains("apiKey\""), "a resolved key must never be serialised");
    }

    [Test]
    public static void Policy_layers_over_rules_config()
    {
        var c = new PolicySettings { ExtraPrivilegedGroups = { "Lab-Admins" }, ServiceAccounts = { "svc-backup" }, DormantDays = 45, PrivilegedThreshold = 3 }.ApplyTo(new RulesConfig());
        Assert.True(c.PrivilegedGroups.Windows.Contains("Lab-Admins") && c.PrivilegedGroups.Linux.Contains("Lab-Admins"), "extra group on both platforms");
        Assert.True(c.PrivilegedGroups.Windows.Contains(WellKnown.Administrators), "built-ins kept");
        Assert.Equal(45, c.DormantDays);
        Assert.Equal(3, c.PrivilegedThreshold);
        Assert.Equal(180, c.ReviewMaxAgeDays, "unset values keep the file's");
        Assert.True(c.ServiceAccounts.Contains("svc-backup"));
    }

    [Test]
    public static void Owner_is_the_nearest_classified_folder()
    {
        var s = Valid();
        s.Classification.Add(new() { Path = "/srv/finance", Level = Classification.Confidential, Owner = "finance" });
        s.Classification.Add(new() { Path = "/srv/finance/payroll", Level = Classification.Restricted, Owner = "payroll" });
        Assert.Equal("payroll", s.OwnerOf("db", "/srv/finance/payroll/2026/jan.csv", Platform.Linux));
        Assert.Equal("finance", s.OwnerOf("db", "/srv/finance/budget", Platform.Linux));
        Assert.Equal(null, s.OwnerOf("db", "/srv/financex", Platform.Linux), "a sibling with the same prefix is not inside");
        s.Classification.Add(new() { Path = @"D:\Shares\HR", Level = Classification.Confidential, Owner = "hr" });
        Assert.Equal("hr", s.OwnerOf("fs", @"d:\shares\hr\Reviews", Platform.Windows));
    }

    [Test]
    public static void Validator_blocks_what_would_break_and_warns_on_the_rest()
    {
        Assert.Equal(0, Check(Valid()).Count(i => i.Error), "a complete setup has no errors");
        var s = Valid();
        s.Organization.Name = ""; s.Organization.Email = "nope";
        var e = Check(s);
        Assert.True(e.Any(i => i.Field == "organization.name" && i.Error));
        Assert.True(e.Any(i => i.Field == "organization.email" && i.Error));

        s = Valid();
        s.Ai = new() { Enabled = true, Provider = "azure-openai", Endpoint = Vera.Ai.AiOptions.Defaults["azure-openai"].endpoint, ApiKeyEnv = "VERA_TEST_NO_SUCH_VAR" };
        e = Check(s);
        Assert.True(e.Any(i => i.Field == "ai.endpoint" && i.Message.Contains("YOUR-RESOURCE")), "placeholder Azure endpoint caught");
        Assert.True(e.Any(i => i.Field == "ai.apiKey"), "missing key caught");
        Assert.False(e.Any(i => i.Field == "ai.model"), "Azure needs no model name");
        Assert.False(Check(s, "ai.apiKey").Any(i => i.Field == "ai.apiKey"), "a stored key satisfies it");

        s = Valid();
        s.Ai = new() { Enabled = true, Provider = "openai-compatible", Endpoint = "http://api.example.com/v1/chat/completions", Model = "m" };
        Assert.True(Check(s).Any(i => i.Field == "ai.endpoint" && i.Error), "plain http to the internet refused");
        s.Ai.Endpoint = "http://10.1.2.3:11434/v1/chat/completions";
        Assert.False(Check(s).Any(i => i.Field == "ai.endpoint"), "plain http on the private network allowed");

        s = Valid();
        s.Integrations.Add(new IntegrationOptions { Kind = IntegrationKind.Jira, Name = "J", Url = "https://x.atlassian.net", ProjectKey = "sec", Secret = "integration.j" });
        s.Integrations.Add(new IntegrationOptions { Kind = IntegrationKind.Email, Name = "E", SmtpHost = "smtp", SmtpPort = 465, From = "a@b.example", To = { "bad" } });
        e = Check(s);
        Assert.True(e.Any(i => i.Field == "integrations.0.projectKey"), "lower-case project key");
        Assert.True(e.Any(i => i.Field == "integrations.0.secret"), "Jira token missing");
        Assert.True(e.Any(i => i.Field == "integrations.1.smtpPort"), "port 465 refused");
        Assert.True(e.Any(i => i.Field == "integrations.1.to"), "bad recipient");

        s = Valid();
        s.Mode = "workstation";
        s.Scope.Remote.Add(new RemoteHost { Name = "db", Address = "db.corp", Roots = { "srv" } });
        e = Check(s);
        Assert.True(e.Any(i => i.Field == "scope.remote.0.address"), "address needs user@");
        Assert.True(e.Any(i => i.Field == "scope.remote.0.roots"), "remote roots are absolute");
    }

    [Test]
    public static void Secret_store_keeps_values_out_of_settings_and_owner_only()
    {
        var dir = Path.Combine(Path.GetTempPath(), "vera-sec-" + Guid.NewGuid().ToString("N")[..8]);
        var st = new SecretStore(dir, machine: false);
        st.Set("ai.apiKey", "sk-test-123");
        st.Save();
        var raw = File.ReadAllText(Path.Combine(dir, SecretStore.FileName));
        if (OperatingSystem.IsWindows()) Assert.False(raw.Contains(Convert.ToBase64String(Encoding.UTF8.GetBytes("sk-test-123"))), "DPAPI-encrypted on Windows");
        else Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(dir, SecretStore.FileName)));
        Assert.Equal("sk-test-123", new SecretStore(dir, false).Get("ai.apiKey"));
        Environment.SetEnvironmentVariable(SecretStore.EnvName("ai.apiKey"), "from-env");
        try { Assert.Equal("from-env", new SecretStore(dir, false).Get("ai.apiKey"), "environment wins"); }
        finally { Environment.SetEnvironmentVariable(SecretStore.EnvName("ai.apiKey"), null); }
        Assert.Equal("VERA_SECRET_INTEGRATION_AB12", SecretStore.EnvName("integration.ab12"));
    }

    private static VeraEvent Ev(string kind, Rating r, int score, string id = "F-0001") =>
        new() { Kind = kind, Host = "fs-01", FindingId = id, Rating = r, Score = score, Title = "Anyone can write /srv/shared", Target = "/srv/shared", Rule = "R01", Recommendation = "Remove write for other", DataOwner = "it-ops" };

    [Test]
    public static void Routing_sends_only_what_each_integration_asked_for()
    {
        var slack = new IntegrationOptions { Kind = IntegrationKind.Slack, MinRating = Rating.High, OnVerified = false };
        var jira = new IntegrationOptions { Kind = IntegrationKind.Jira, MinRating = Rating.Critical };
        Assert.True(Notifier.Wants(slack, Ev(EventKind.FindingNew, Rating.High, 15)));
        Assert.False(Notifier.Wants(slack, Ev(EventKind.FindingNew, Rating.Medium, 8)));
        Assert.False(Notifier.Wants(slack, Ev(EventKind.FindingVerified, Rating.High, 15)), "verified turned off");
        Assert.False(Notifier.Wants(jira, Ev(EventKind.FindingNew, Rating.High, 15)), "below the ticket threshold");
        Assert.True(Notifier.Wants(jira, Ev(EventKind.FindingNew, Rating.Critical, 25)));
        Assert.False(Notifier.Wants(jira, Ev(EventKind.FindingVerified, Rating.Critical, 25)), "ticket systems get new findings only");
    }

    [Test]
    public static void Integrations_send_the_right_shapes()
    {
        using var cap = new Capture(r => r.Path switch
        {
            var p when p.EndsWith("/rest/api/2/issue") => (201, "{\"key\":\"SEC-101\"}"),
            var p when p.Contains("/api/now/table/incident") => (201, "{\"result\":{\"number\":\"INC0010042\"}}"),
            "/fail" => (401, "{\"error\":\"bad token\"}"),
            _ => (200, "{}")
        });
        var secrets = new Dictionary<string, string> { ["w"] = "s3cret", ["hec"] = "hec-token", ["jira"] = "jt", ["sn"] = "pw" };
        var list = new List<IntegrationOptions>
        {
            new() { Id = "a", Name = "Slack", Kind = IntegrationKind.Slack, Url = cap.Url + "/slack" },
            new() { Id = "b", Name = "Hook", Kind = IntegrationKind.Webhook, Url = cap.Url + "/hook", Secret = "w" },
            new() { Id = "c", Name = "Splunk", Kind = IntegrationKind.SplunkHec, Url = cap.Url, Secret = "hec", Index = "security" },
            new() { Id = "d", Name = "Jira", Kind = IntegrationKind.Jira, Url = cap.Url, Username = "r@x.example", Secret = "jira", ProjectKey = "SEC", MinRating = Rating.High },
            new() { Id = "e", Name = "SNOW", Kind = IntegrationKind.ServiceNow, Url = cap.Url, Username = "vera", Secret = "sn", AssignmentGroup = "InfoSec", MinRating = Rating.High },
            new() { Id = "f", Name = "Broken", Kind = IntegrationKind.Teams, Url = cap.Url + "/fail" }
        };
        using var http = new HttpClient();
        var events = new List<VeraEvent> { Ev(EventKind.FindingNew, Rating.Critical, 25), Ev(EventKind.FindingNew, Rating.High, 15, "F-0002"), Ev(EventKind.FindingNew, Rating.Low, 3, "F-0003") };
        var res = new Notifier(list, n => secrets.GetValueOrDefault(n), http).SendAsync(events).GetAwaiter().GetResult();

        Assert.Equal(5, res.Count(r => r.Ok), "five succeed: " + string.Join("; ", res.Select(r => r.Name + " " + r.Message)));
        var bad = res.Single(r => r.Name == "Broken");
        Assert.False(bad.Ok); Assert.Contains("credentials were rejected", bad.Message);

        var slack = cap.Seen.Single(r => r.Path == "/slack");
        Assert.Contains("2 new findings", slack.Body);
        Assert.False(slack.Body.Contains("F-0003"), "Low is below the Slack threshold");

        var hook = cap.Seen.Single(r => r.Path == "/hook");
        var sig = "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes("s3cret"), Encoding.UTF8.GetBytes(hook.Body)));
        Assert.Equal(sig, hook.Headers["x-vera-signature"], "HMAC over the exact body");

        var hec = cap.Seen.Single(r => r.Path == "/services/collector/event");
        Assert.Equal("Splunk hec-token", hec.Headers["authorization"]);
        Assert.Equal(2, hec.Body.Trim().Split('\n').Length, "one JSON event per line");
        Assert.Contains("\"index\":\"security\"", hec.Body);

        var issues = cap.Seen.Where(r => r.Path == "/rest/api/2/issue").ToList();
        Assert.Equal(2, issues.Count, "a Jira issue per finding at High or above");
        Assert.Equal("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("r@x.example:jt")), issues[0].Headers["authorization"]);
        var fields = JsonDocument.Parse(issues[0].Body).RootElement.GetProperty("fields");
        Assert.Equal("SEC", fields.GetProperty("project").GetProperty("key").GetString());
        Assert.Contains("[VERA F-0001] Critical", fields.GetProperty("summary").GetString()!);
        Assert.Contains("Data owner: it-ops", fields.GetProperty("description").GetString()!);
        Assert.Contains("SEC-101", res.Single(r => r.Name == "Jira").Message);

        var inc = cap.Seen.First(r => r.Path.Contains("/api/now/table/incident"));
        Assert.Contains("sysparm_input_display_value=true", inc.Path);
        var b = JsonDocument.Parse(inc.Body).RootElement;
        Assert.Equal("1", b.GetProperty("impact").GetString(), "Critical is impact 1");
        Assert.Equal("vera-F-0001", b.GetProperty("correlation_id").GetString());
        Assert.Equal("InfoSec", b.GetProperty("assignment_group").GetString());
    }

    [Test]
    public static void Ticket_limit_holds_back_the_rest()
    {
        using var cap = new Capture(_ => (201, "{\"key\":\"SEC-1\"}"));
        var jira = new IntegrationOptions { Name = "Jira", Kind = IntegrationKind.Jira, Url = cap.Url, Secret = "t", ProjectKey = "SEC", MinRating = Rating.Low, MaxTickets = 3 };
        using var http = new HttpClient();
        var ev = Enumerable.Range(1, 10).Select(i => Ev(EventKind.FindingNew, Rating.High, i, $"F-{i:0000}")).ToList();
        var r = new Notifier(new[] { jira }, _ => "tok", http).SendAsync(ev).GetAwaiter().GetResult().Single();
        Assert.Equal(3, cap.Seen.Count);
        Assert.Contains("7 more held back", r.Message);
        Assert.Equal("Bearer tok", cap.Seen[0].Headers["authorization"], "no account email: a personal access token");
    }

    [Test]
    public static void Syslog_is_rfc5424_over_udp()
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        var opt = new IntegrationOptions { Name = "SIEM", Kind = IntegrationKind.Syslog, Host = "127.0.0.1", Port = port, Protocol = "udp", MinRating = Rating.Low };
        using var http = new HttpClient();
        var r = new Notifier(new[] { opt }, _ => null, http).SendAsync(new[] { Ev(EventKind.FindingNew, Rating.Critical, 25) }).GetAwaiter().GetResult().Single();
        Assert.True(r.Ok, r.Message);
        var got = udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        var line = Encoding.UTF8.GetString(got.Buffer);
        Assert.True(line.StartsWith("<130>1 "), "local0.crit: " + line);
        Assert.Contains(" fs-01 vera - finding.new [vera@32473 finding=\"F-0001\" rating=\"Critical\"", line);
    }

    [Test]
    public static void Ai_providers_build_their_own_requests()
    {
        using var cap = new Capture(r => r.Path.EndsWith("/messages") ? (200, "{\"content\":[{\"type\":\"text\",\"text\":\"OK\"}]}") : (200, "{\"choices\":[{\"message\":{\"content\":\"OK\"}}]}"));
        using var http = new HttpClient();
        var a = new Vera.Ai.Explainer(new Vera.Ai.AiOptions { Enabled = true, Provider = "anthropic", Endpoint = cap.Url + "/v1/messages", Model = "claude-sonnet-5-5", ApiKey = "k1" }, http).PingAsync().GetAwaiter().GetResult();
        Assert.Equal("OK", a.reply);
        Assert.Equal("k1", cap.Seen[0].Headers["x-api-key"]);
        new Vera.Ai.Explainer(new Vera.Ai.AiOptions { Enabled = true, Provider = "azure-openai", Endpoint = cap.Url + "/openai/deployments/d/chat/completions?api-version=2024-10-21", Model = "", ApiKey = "k2" }, http).PingAsync().GetAwaiter().GetResult();
        Assert.Equal("k2", cap.Seen[1].Headers["api-key"]);
        Assert.False(cap.Seen[1].Body.Contains("\"model\""), "Azure takes the model from the deployment");
        new Vera.Ai.Explainer(new Vera.Ai.AiOptions { Enabled = true, Provider = "openai-compatible", Endpoint = cap.Url + "/v1/chat/completions", Model = "llama3.1" }, http).PingAsync().GetAwaiter().GetResult();
        Assert.False(cap.Seen[2].Headers.ContainsKey("authorization"), "no key, no header");
        var ex = Assert.Throws<InvalidOperationException>(() => new Vera.Ai.Explainer(new Vera.Ai.AiOptions { Provider = "openai", Endpoint = cap.Url, Model = "m", ApiKeyEnv = "VERA_TEST_NO_SUCH_VAR" }, http).PingAsync().GetAwaiter().GetResult());
        Assert.Contains("No API key", ex.Message);
    }

    [Test]
    public static void Wizard_server_requires_its_token_and_loopback_host()
    {
        using var w = new WizardServer(settingsPath: "none").Start();
        using var http = new HttpClient();
        var bare = $"http://127.0.0.1:{w.Port}";
        Assert.Equal(HttpStatusCode.Forbidden, http.GetAsync(bare + "/").GetAwaiter().GetResult().StatusCode, "no token");
        var page = http.GetAsync(w.Url).GetAwaiter().GetResult();
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("VERA setup", page.Content.ReadAsStringAsync().GetAwaiter().GetResult());
        Assert.Contains("frame-ancestors 'none'", string.Join(" ", page.Headers.GetValues("Content-Security-Policy")));

        HttpResponseMessage Post(string path, string? token, string host = "")
        {
            var req = new HttpRequestMessage(HttpMethod.Post, bare + path) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
            if (token is not null) req.Headers.Add("X-Vera-Token", token);
            if (host.Length > 0) req.Headers.Host = host;
            return http.SendAsync(req).GetAwaiter().GetResult();
        }
        var token = w.Url.Split("t=")[1];
        Assert.Equal(HttpStatusCode.Forbidden, Post("/api/state", null).StatusCode, "API without token");
        Assert.Equal(HttpStatusCode.Forbidden, Post("/api/state", token, "evil.example").StatusCode, "DNS-rebinding host");
        var state = Post("/api/state", token);
        Assert.Equal(HttpStatusCode.OK, state.StatusCode);
        var j = JsonDocument.Parse(state.Content.ReadAsStringAsync().GetAwaiter().GetResult()).RootElement;
        Assert.Equal(Environment.MachineName, j.GetProperty("environment").GetProperty("host").GetString());
        Assert.False(j.GetProperty("existing").GetBoolean());
    }

    [Test]
    public static void Schedules_render_for_each_system()
    {
        var weekly = new ScheduleSettings { Enabled = true, Frequency = "weekly", Day = DayOfWeek.Tuesday, Time = "03:15" };
        Assert.Equal("Tue *-*-* 03:15:00", Schedule.OnCalendar(weekly));
        Assert.Equal("*-*-05 01:00:00", Schedule.OnCalendar(new() { Frequency = "monthly", DayOfMonth = 5, Time = "01:00" }));
        var (service, timer) = Schedule.SystemdUnits(weekly, "/usr/local/bin/vera", "/etc/vera/settings.json");
        Assert.Contains("ExecStart=/usr/local/bin/vera run-scheduled --settings /etc/vera/settings.json", service);
        Assert.Contains("Persistent=true", timer);
        var args = Schedule.SchtasksCreate(weekly, @"C:\Program Files\VERA\vera.exe", @"C:\ProgramData\VERA\settings.json");
        Assert.Equal(@"""C:\Program Files\VERA\vera.exe"" run-scheduled --settings ""C:\ProgramData\VERA\settings.json""", args[Array.IndexOf(args, "/TR") + 1]);
        Assert.Equal("TUE", args[Array.IndexOf(args, "/D") + 1]);
        Assert.Equal("SYSTEM", args[Array.IndexOf(args, "/RU") + 1]);
        Assert.Equal("15 3 * * 2 root /usr/local/bin/vera run-scheduled --settings /etc/vera/settings.json", Schedule.CronLine(weekly, "/usr/local/bin/vera", "/etc/vera/settings.json"));
    }

    [Test]
    public static void Classification_from_setup_never_overwrites_the_app()
    {
        var db = Path.Combine(Path.GetTempPath(), $"vera-cls-{Guid.NewGuid():N}.db");
        using var store = new Vera.Data.VeraStore(db);
        var d = new LinuxScan().Dir("/srv", "0755", 0, 0).Dir("/srv/hr", "0750", 0, 0).D;
        store.SaveScan(d);
        store.Classify(new ClassificationTag { HostId = d.Host.Id, Path = "/srv/hr", Level = Classification.Restricted, SetBy = "app", SetOn = DateTimeOffset.UtcNow });
        var s = Valid();
        s.Classification.Add(new() { Host = d.Host.Name, Path = "/srv/hr", Level = Classification.Internal });
        s.Classification.Add(new() { Host = d.Host.Name, Path = "/srv/finance", Level = Classification.Confidential });
        Assert.Equal(1, ClassificationSync.Apply(s, store));
        Assert.Equal(0, ClassificationSync.Apply(s, store), "repeatable");
        var tags = store.Classifications(d.Host.Id).ToDictionary(t => t.Path, t => t.Level);
        Assert.Equal(Classification.Restricted, tags["/srv/hr"], "the app's decision stands");
        Assert.Equal(Classification.Confidential, tags["/srv/finance"]);
    }

    [Test]
    public static void Apply_writes_settings_key_and_secrets_and_prunes_old_secrets()
    {
        if (OperatingSystem.IsWindows()) throw new SkipException("uses XDG folders");
        var tmp = Path.Combine(Path.GetTempPath(), "vera-apply-" + Guid.NewGuid().ToString("N")[..8]);
        Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", Path.Combine(tmp, "cfg"));
        try
        {
            var s = Valid();
            s.Reports = new() { Sign = true, SigningKey = "" };
            s.Integrations.Add(new IntegrationOptions { Id = "aa", Kind = IntegrationKind.Webhook, Name = "Hook", Url = "https://x.example", Secret = "integration.aa" });
            var r = new SetupApplier(s, new Dictionary<string, string> { ["integration.aa"] = "s1" }, "user").Run();
            Assert.True(r.All(x => x.Ok), string.Join("; ", r.Where(x => !x.Ok).Select(x => x.Title + ": " + x.Message)));
            var dir = Path.Combine(tmp, "cfg", "vera");
            var saved = VeraSettings.Load(Path.Combine(dir, "settings.json"));
            Assert.Equal(Path.Combine(dir, "keys", "signing.pem"), saved.Reports.SigningKey, "the created key is recorded");
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(saved.Reports.SigningKey));
            Assert.False(File.ReadAllText(Path.Combine(dir, "settings.json")).Contains("s1"), "no secret in settings");
            Assert.Equal("s1", new SecretStore(dir, false).Get("integration.aa"));

            s.Integrations.Clear();
            r = new SetupApplier(s, new Dictionary<string, string>(), "user").Run();
            Assert.Contains("1 no longer used, removed", r.Single(x => x.Id == "secrets").Message);
            Assert.Equal(null, new SecretStore(dir, false).Get("integration.aa"));
            Assert.True(Directory.GetFiles(dir, "settings.json.bak-*").Length == 1, "previous settings kept");
        }
        finally { Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", null); }
    }

    [Test]
    public static void Github_runner_baseline_covers_the_runner_and_nothing_in_the_lab()
    {
        // what CI reported on GitHub's Ubuntu runner (run #16): the image's own setup, not the lab
        var b = Baseline.Load(WindowsLabRuleTests.Root("lab/linux/baseline.github-runner.json"));
        foreach (var (rule, path) in new[]
        {
            ("R01", "/usr/local/bin"), ("R03", "/usr/local/bin"), ("R06", "/home/eli"), ("R06", "/home/svc-backup"), ("R06", "/opt/tools"),
            ("R10", "/home/runner"), ("R17", "/etc/sudoers.d/90-cloud-init-users:4"), ("R17", "/etc/sudoers.d/runner:1"), ("R18", "/home/packer/.ssh/authorized_keys"),
            // run #18, after the folder-level entries: files inside /usr/local/bin, and the image's ubuntu account
            ("R01", "/usr/local/bin/helm"), ("R01", "/usr/local/bin/cmake-gui"), ("R18", "/home/ubuntu/.ssh/authorized_keys")
        })
            Assert.True(b.Covers(rule, Platform.Linux, path, "runner"), $"{rule} {path} is covered");
        // and it hides none of the seeded lab problems
        foreach (var (rule, path) in new[]
        {
            ("R01", "/opt/tools/bin"), ("R03", "/opt/tools/bin"), ("R06", "/srv/hr"), ("R10", "/srv/finance/reports"), ("R17", "/etc/sudoers.d/50-contractors:1"),
            ("R18", "/root/.ssh/authorized_keys"), ("R18", "/home/oldtemp/.ssh/authorized_keys"), ("R15", "/usr/local/bin/backup-helper"), ("R16", "/usr/local/bin/py3")
        })
            Assert.False(b.Covers(rule, Platform.Linux, path), $"{rule} {path} stays visible");
    }
}
