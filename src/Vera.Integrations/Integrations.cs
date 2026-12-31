using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Mail;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Vera.Core;

namespace Vera.Integrations;

/// <summary>The systems VERA can send to. Notification channels get summaries; ticket systems get one ticket per finding.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum IntegrationKind { Slack, Teams, Email, Webhook, SplunkHec, Syslog, Jira, ServiceNow }

/// <summary>One configured destination. Secrets are never stored here: <see cref="Secret"/> names an entry in the secret store.</summary>
public sealed class IntegrationOptions
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public IntegrationKind Kind { get; set; }
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;

    /// <summary>Webhook URL (Slack, Teams, webhook), HEC base URL, Jira base URL or ServiceNow instance URL.</summary>
    public string? Url { get; set; }
    /// <summary>Jira account email, ServiceNow user or SMTP user. Empty for token-only systems.</summary>
    public string? Username { get; set; }
    /// <summary>Name of the secret-store entry holding the token, password or signing secret.</summary>
    public string? Secret { get; set; }

    // email
    public string? SmtpHost { get; set; }
    public int SmtpPort { get; set; } = 587;
    public bool StartTls { get; set; } = true;
    public string? From { get; set; }
    public List<string> To { get; set; } = new();

    // syslog
    public string? Host { get; set; }
    public int Port { get; set; } = 514;
    /// <summary>udp, tcp or tls.</summary>
    public string Protocol { get; set; } = "udp";

    // Jira
    public string? ProjectKey { get; set; }
    public string IssueType { get; set; } = "Task";

    // ServiceNow
    public string Table { get; set; } = "incident";
    public string? AssignmentGroup { get; set; }

    // Splunk
    public string? Index { get; set; }

    // webhook
    /// <summary>Optional header carrying the secret as-is (for gateways that expect an API key header). Without it the secret signs the body.</summary>
    public string? SecretHeader { get; set; }

    // routing
    /// <summary>Lowest rating that is sent (notifications) or ticketed (Jira, ServiceNow).</summary>
    public Rating MinRating { get; set; } = Rating.High;
    public bool OnVerified { get; set; } = true;
    public bool OnFailed { get; set; } = true;
    public bool OnScanCompleted { get; set; }
    /// <summary>Tickets created per run at most, so a first scan cannot flood a queue.</summary>
    public int MaxTickets { get; set; } = 25;

    [JsonIgnore] public bool IsTicketing => Kind is IntegrationKind.Jira or IntegrationKind.ServiceNow;
}

/// <summary>Network settings shared by every outbound call (AI included).</summary>
public sealed class NetworkOptions
{
    /// <summary>system (the machine's proxy settings), none, or custom.</summary>
    public string Proxy { get; set; } = "system";
    public string? ProxyUrl { get; set; }
    public int TimeoutSeconds { get; set; } = 30;

    public HttpClient CreateClient()
    {
        var h = new SocketsHttpHandler { ConnectTimeout = TimeSpan.FromSeconds(Math.Min(TimeoutSeconds, 15)) };
        switch (Proxy)
        {
            case "none": h.UseProxy = false; break;
            case "custom" when !string.IsNullOrWhiteSpace(ProxyUrl): h.Proxy = new WebProxy(ProxyUrl); h.UseProxy = true; break;
        }
        var c = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(TimeoutSeconds) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd($"VERA/{typeof(NetworkOptions).Assembly.GetName().Version?.ToString(3) ?? "0"}");
        return c;
    }
}

public static class EventKind
{
    public const string FindingNew = "finding.new";
    public const string FindingVerified = "finding.verified";
    public const string FindingFailed = "finding.verification_failed";
    public const string FindingReopened = "finding.reopened";
    public const string ScanCompleted = "scan.completed";
    public const string Test = "test";
}

/// <summary>Something that happened in VERA, flattened for sending. Built by the caller from the register.</summary>
public sealed record VeraEvent
{
    public string Kind { get; init; } = EventKind.Test;
    public DateTimeOffset Time { get; init; } = DateTimeOffset.UtcNow;
    public string Host { get; init; } = Environment.MachineName;
    public string? FindingId { get; init; }
    public Rating? Rating { get; init; }
    public int? Score { get; init; }
    public string Title { get; init; } = "";
    public string? Target { get; init; }
    public string? Rule { get; init; }
    public string? Recommendation { get; init; }
    public string? DataOwner { get; init; }
    public string? Detail { get; init; }

    public string Label => Kind switch
    {
        EventKind.FindingNew => "New finding",
        EventKind.FindingVerified => "Fix verified",
        EventKind.FindingFailed => "Fix not verified",
        EventKind.FindingReopened => "Finding reopened",
        EventKind.ScanCompleted => "Scan completed",
        _ => "Test message"
    };
}

public sealed record SendResult(string IntegrationId, string Name, bool Ok, string Message, int Sent = 0, long Milliseconds = 0);

/// <summary>Sends events to every enabled integration whose routing matches. One failure never stops the others.</summary>
public sealed class Notifier(IReadOnlyList<IntegrationOptions> integrations, Func<string, string?> secret, HttpClient http)
{
    public async Task<List<SendResult>> SendAsync(IReadOnlyList<VeraEvent> events, CancellationToken ct = default)
    {
        var results = new List<SendResult>();
        foreach (var i in integrations.Where(i => i.Enabled))
        {
            var mine = events.Where(e => Wants(i, e)).ToList();
            if (mine.Count == 0) continue;
            results.Add(await SendOneAsync(i, mine, ct));
        }
        return results;
    }

    public Task<SendResult> TestAsync(IntegrationOptions i, CancellationToken ct = default) =>
        SendOneAsync(i, new[] { new VeraEvent { Kind = EventKind.Test, Title = "VERA test message", Detail = $"Sent from {Environment.MachineName} to check the connection. If you can read this, it works." } }, ct);

    public static bool Wants(IntegrationOptions i, VeraEvent e) => e.Kind switch
    {
        EventKind.Test => true,
        EventKind.FindingNew => e.Rating is { } r && r >= i.MinRating,
        EventKind.FindingVerified => !i.IsTicketing && i.OnVerified,
        EventKind.FindingFailed or EventKind.FindingReopened => !i.IsTicketing && i.OnFailed,
        EventKind.ScanCompleted => !i.IsTicketing && i.OnScanCompleted,
        _ => false
    };

    private async Task<SendResult> SendOneAsync(IntegrationOptions i, IReadOnlyList<VeraEvent> events, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var (sent, note) = i.Kind switch
            {
                IntegrationKind.Slack => (await PostJson(i, Payloads.Slack(events), ct), ""),
                IntegrationKind.Teams => (await PostJson(i, Payloads.Teams(events), ct), ""),
                IntegrationKind.Webhook => (await Webhook(i, events, ct), ""),
                IntegrationKind.SplunkHec => (await Splunk(i, events, ct), ""),
                IntegrationKind.Syslog => (await Syslog(i, events, ct), ""),
                IntegrationKind.Email => (await Email(i, events, ct), ""),
                IntegrationKind.Jira => await Tickets(i, events, Jira, ct),
                IntegrationKind.ServiceNow => await Tickets(i, events, ServiceNow, ct),
                _ => throw new NotSupportedException(i.Kind.ToString())
            };
            if (events is [{ Kind: EventKind.Test }] && i.IsTicketing)
                return new SendResult(i.Id, i.Name, true, "Connected:" + note.Trim().TrimStart('(').TrimEnd(')').Insert(0, " "), 0, sw.ElapsedMilliseconds);
            return new SendResult(i.Id, i.Name, true, $"Sent {sent} {(i.IsTicketing ? "ticket" : "message")}{(sent == 1 ? "" : "s")}{note}", sent, sw.ElapsedMilliseconds);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new SendResult(i.Id, i.Name, false, Friendly.Describe(ex), 0, sw.ElapsedMilliseconds);
        }
    }

    private string Need(string? v, string what) => string.IsNullOrWhiteSpace(v) ? throw new InvalidOperationException($"{what} is not set") : v.Trim();
    private string SecretOf(IntegrationOptions i, string what) =>
        i.Secret is { } name && secret(name) is { Length: > 0 } s ? s : throw new InvalidOperationException($"{what} is not set");

    private async Task<int> PostJson(IntegrationOptions i, object body, CancellationToken ct)
    {
        using var res = await http.PostAsync(Need(i.Url, "Webhook URL"), Body(body), ct);
        await Ensure(res, ct);
        return 1;
    }

    private async Task<int> Webhook(IntegrationOptions i, IReadOnlyList<VeraEvent> events, CancellationToken ct)
    {
        var body = JsonSerializer.Serialize(new { source = "vera", sent = DateTimeOffset.UtcNow, events }, Json.Compact);
        using var req = new HttpRequestMessage(HttpMethod.Post, Need(i.Url, "Webhook URL")) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        req.Headers.Add("X-Vera-Event", events.Count == 1 ? events[0].Kind : "batch");
        if (i.Secret is { } n && secret(n) is { Length: > 0 } s)
        {
            if (!string.IsNullOrWhiteSpace(i.SecretHeader)) req.Headers.TryAddWithoutValidation(i.SecretHeader.Trim(), s);
            else req.Headers.Add("X-Vera-Signature", "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(s), Encoding.UTF8.GetBytes(body))));
        }
        using var res = await http.SendAsync(req, ct);
        await Ensure(res, ct);
        return 1;
    }

    private async Task<int> Splunk(IntegrationOptions i, IReadOnlyList<VeraEvent> events, CancellationToken ct)
    {
        var url = Need(i.Url, "HEC URL").TrimEnd('/');
        if (!url.Contains("/services/collector", StringComparison.OrdinalIgnoreCase)) url += "/services/collector/event";
        var sb = new StringBuilder();
        foreach (var e in events)
            sb.Append(JsonSerializer.Serialize(new { time = e.Time.ToUnixTimeMilliseconds() / 1000.0, host = e.Host, source = "vera", sourcetype = "vera:" + e.Kind, index = string.IsNullOrWhiteSpace(i.Index) ? null : i.Index, @event = e }, Json.Compact)).Append('\n');
        using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = new StringContent(sb.ToString(), Encoding.UTF8, "application/json") };
        req.Headers.TryAddWithoutValidation("Authorization", "Splunk " + SecretOf(i, "HEC token"));
        using var res = await http.SendAsync(req, ct);
        await Ensure(res, ct);
        return events.Count;
    }

    private async Task<int> Syslog(IntegrationOptions i, IReadOnlyList<VeraEvent> events, CancellationToken ct)
    {
        var host = Need(i.Host, "Syslog server");
        var lines = events.Select(Payloads.Syslog).ToList();
        switch (i.Protocol.ToLowerInvariant())
        {
            case "udp":
                using (var u = new UdpClient())
                {
                    u.Connect(host, i.Port);
                    foreach (var l in lines) await u.SendAsync(Encoding.UTF8.GetBytes(l), ct);
                }
                break;
            case "tcp" or "tls":
                using (var t = new TcpClient())
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(TimeSpan.FromSeconds(10));
                    await t.ConnectAsync(host, i.Port, cts.Token);
                    Stream s = t.GetStream();
                    if (i.Protocol.Equals("tls", StringComparison.OrdinalIgnoreCase))
                    {
                        var ssl = new SslStream(s);
                        await ssl.AuthenticateAsClientAsync(host);
                        s = ssl;
                    }
                    // RFC 6587 octet counting: unambiguous framing for messages that may contain newlines
                    foreach (var l in lines)
                    {
                        var b = Encoding.UTF8.GetBytes(l);
                        await s.WriteAsync(Encoding.ASCII.GetBytes($"{b.Length} "), ct);
                        await s.WriteAsync(b, ct);
                    }
                    await s.FlushAsync(ct);
                }
                break;
            default: throw new InvalidOperationException($"Unknown syslog protocol {i.Protocol}; use udp, tcp or tls");
        }
        return lines.Count;
    }

    private async Task<int> Email(IntegrationOptions i, IReadOnlyList<VeraEvent> events, CancellationToken ct)
    {
        if (i.To.Count == 0) throw new InvalidOperationException("No recipients set");
        using var smtp = new SmtpClient(Need(i.SmtpHost, "SMTP server"), i.SmtpPort) { EnableSsl = i.StartTls, DeliveryMethod = SmtpDeliveryMethod.Network, Timeout = (int)http.Timeout.TotalMilliseconds };
        if (!string.IsNullOrWhiteSpace(i.Username)) smtp.Credentials = new NetworkCredential(i.Username, SecretOf(i, "SMTP password"));
        var (subject, body) = Payloads.Text(events);
        using var m = new MailMessage { From = new MailAddress(Need(i.From, "From address"), "VERA"), Subject = subject, Body = body, BodyEncoding = Encoding.UTF8, SubjectEncoding = Encoding.UTF8 };
        foreach (var t in i.To) m.To.Add(t);
        await smtp.SendMailAsync(m, ct);
        return 1;
    }

    private async Task<(int, string)> Tickets(IntegrationOptions i, IReadOnlyList<VeraEvent> events, Func<IntegrationOptions, VeraEvent, CancellationToken, Task<string>> create, CancellationToken ct)
    {
        var list = events.Where(e => e.Kind is EventKind.FindingNew or EventKind.Test).OrderByDescending(e => e.Score ?? 0).ToList();
        var take = list.Take(Math.Max(1, i.MaxTickets)).ToList();
        var keys = new List<string>();
        foreach (var e in take) keys.Add(await create(i, e, ct));
        var over = list.Count - take.Count;
        return (keys.Count, $" ({string.Join(", ", keys)}){(over > 0 ? $"; {over} more held back by the per-run limit" : "")}");
    }

    private AuthenticationHeaderPair Auth(IntegrationOptions i, string what) =>
        string.IsNullOrWhiteSpace(i.Username)
            ? new("Bearer", SecretOf(i, what))
            : new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{i.Username.Trim()}:{SecretOf(i, what)}")));

    private readonly record struct AuthenticationHeaderPair(string Scheme, string Value);

    private async Task<JsonElement> Call(HttpMethod m, string url, AuthenticationHeaderPair auth, object? body, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(m, url);
        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(auth.Scheme, auth.Value);
        req.Headers.Accept.ParseAdd("application/json");
        if (body is not null) req.Content = Body(body);
        using var res = await http.SendAsync(req, ct);
        await Ensure(res, ct);
        var text = await res.Content.ReadAsStringAsync(ct);
        return text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone();
    }

    private async Task<string> Jira(IntegrationOptions i, VeraEvent e, CancellationToken ct)
    {
        var url = Need(i.Url, "Jira URL").TrimEnd('/');
        var key = Need(i.ProjectKey, "Project key");
        var auth = Auth(i, "API token");
        if (e.Kind == EventKind.Test)
        {
            // a test never creates a ticket: it proves the token works and the project exists
            var me = await Call(HttpMethod.Get, $"{url}/rest/api/2/myself", auth, null, ct);
            var p = await Call(HttpMethod.Get, $"{url}/rest/api/2/project/{Uri.EscapeDataString(key)}", auth, null, ct);
            return $"signed in as {Str(me, "displayName") ?? Str(me, "name") ?? "?"}, project {Str(p, "name") ?? key}";
        }
        var labels = new[] { "vera", "vera-" + e.FindingId, "vera-" + e.Rating?.ToString().ToLowerInvariant() };
        var r = await Call(HttpMethod.Post, $"{url}/rest/api/2/issue", auth, new
        {
            fields = new { project = new { key }, summary = Payloads.TicketTitle(e), issuetype = new { name = i.IssueType }, description = Payloads.TicketBody(e), labels }
        }, ct);
        return Str(r, "key") ?? "created";
    }

    private async Task<string> ServiceNow(IntegrationOptions i, VeraEvent e, CancellationToken ct)
    {
        var url = Need(i.Url, "Instance URL").TrimEnd('/');
        var table = string.IsNullOrWhiteSpace(i.Table) ? "incident" : i.Table.Trim();
        var auth = Auth(i, "Password");
        if (e.Kind == EventKind.Test)
        {
            await Call(HttpMethod.Get, $"{url}/api/now/table/{table}?sysparm_limit=1&sysparm_fields=number", auth, null, ct);
            return $"read access to {table} confirmed";
        }
        var (impact, urgency) = e.Rating switch { Rating.Critical => ("1", "1"), Rating.High => ("2", "2"), Rating.Medium => ("3", "2"), _ => ("3", "3") };
        var r = await Call(HttpMethod.Post, $"{url}/api/now/table/{table}?sysparm_input_display_value=true", auth, new Dictionary<string, string?>
        {
            ["short_description"] = Payloads.TicketTitle(e),
            ["description"] = Payloads.TicketBody(e),
            ["impact"] = impact, ["urgency"] = urgency,
            ["correlation_id"] = "vera-" + e.FindingId, ["correlation_display"] = "VERA",
            ["assignment_group"] = string.IsNullOrWhiteSpace(i.AssignmentGroup) ? null : i.AssignmentGroup.Trim()
        }.Where(kv => kv.Value is not null).ToDictionary(), ct);
        return r.ValueKind == JsonValueKind.Object && r.TryGetProperty("result", out var res) ? Str(res, "number") ?? "created" : "created";
    }

    /// <summary>A buffered JSON body with Content-Length: some gateways reject chunked uploads.</summary>
    private static StringContent Body(object o) => new(JsonSerializer.Serialize(o, Json.Compact), Encoding.UTF8, "application/json");

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static async Task Ensure(HttpResponseMessage res, CancellationToken ct)
    {
        if (res.IsSuccessStatusCode) return;
        var body = await res.Content.ReadAsStringAsync(ct);
        throw new HttpRequestException(Friendly.Status(res.StatusCode, body), null, res.StatusCode);
    }
}

/// <summary>Message shapes for each system. Text stays plain; no system gets more than it needs.</summary>
public static class Payloads
{
    public static string TicketTitle(VeraEvent e) =>
        e.Kind == EventKind.Test ? "VERA test" : $"[VERA {e.FindingId}] {e.Rating}: {Clip(e.Title, 180)}";

    public static string TicketBody(VeraEvent e)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"VERA raised finding {e.FindingId} on {e.Host}.");
        sb.AppendLine();
        sb.AppendLine($"Rating: {e.Rating} (score {e.Score})");
        if (e.Rule is not null) sb.AppendLine($"Rule: {e.Rule}");
        if (e.Target is not null) sb.AppendLine($"Where: {e.Target}");
        if (e.DataOwner is not null) sb.AppendLine($"Data owner: {e.DataOwner}");
        if (e.Recommendation is not null) { sb.AppendLine(); sb.AppendLine("Recommendation:"); sb.AppendLine(e.Recommendation); }
        sb.AppendLine();
        sb.AppendLine($"Mark it remediated in VERA when done (vera remediated {e.FindingId}); the next scan verifies the fix. Closing this ticket does not close the finding.");
        return sb.ToString();
    }

    public static (string subject, string body) Text(IReadOnlyList<VeraEvent> events)
    {
        if (events.Count == 1 && events[0].Kind == EventKind.Test) return ("VERA test message", events[0].Detail ?? "");
        var host = events.Select(e => e.Host).Distinct().Count() == 1 ? events[0].Host : "several hosts";
        var counts = events.GroupBy(e => e.Label).Select(g => $"{g.Count()} {g.Key.ToLowerInvariant()}{(g.Count() == 1 ? "" : "s")}");
        var subject = $"VERA · {host}: {string.Join(", ", counts)}";
        var sb = new StringBuilder();
        foreach (var g in events.GroupBy(e => e.Label))
        {
            sb.AppendLine(g.Key.ToUpperInvariant());
            foreach (var e in g.OrderByDescending(e => e.Score ?? 0).Take(15))
                sb.AppendLine(e.FindingId is null ? $"  {e.Title}{(e.Detail is null ? "" : " · " + e.Detail)}" : $"  {e.FindingId}  {e.Rating,-8} {Clip(e.Title, 110)}");
            if (g.Count() > 15) sb.AppendLine($"  … and {g.Count() - 15} more");
            sb.AppendLine();
        }
        sb.Append("Details: vera findings, or the VERA desktop app.");
        return (subject, sb.ToString());
    }

    public static object Slack(IReadOnlyList<VeraEvent> events)
    {
        var (subject, body) = Text(events);
        return new { text = subject, blocks = new object[] { new { type = "section", text = new { type = "mrkdwn", text = Clip($"*{Esc(subject)}*\n```{Esc(body)}", 2990) + "```"   /* Slack refuses a section over 3,000 characters */ } } } };
        static string Esc(string s) => s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
    }

    /// <summary>Adaptive card for a Teams Workflows webhook ("Post to a channel when a webhook request is received").</summary>
    public static object Teams(IReadOnlyList<VeraEvent> events)
    {
        var (subject, body) = Text(events);
        return new
        {
            type = "message",
            attachments = new[]
            {
                new
                {
                    contentType = "application/vnd.microsoft.card.adaptive",
                    content = new Dictionary<string, object>
                    {
                        ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json", ["type"] = "AdaptiveCard", ["version"] = "1.4",
                        ["body"] = new object[]
                        {
                            new { type = "TextBlock", text = subject, weight = "Bolder", size = "Medium", wrap = true },
                            new { type = "TextBlock", text = body, wrap = true, fontType = "Monospace", size = "Small" }
                        }
                    }
                }
            }
        };
    }

    /// <summary>RFC 5424, facility local0. Severity follows the rating.</summary>
    public static string Syslog(VeraEvent e)
    {
        var sev = e.Kind switch
        {
            EventKind.FindingNew => e.Rating switch { Rating.Critical => 2, Rating.High => 3, Rating.Medium => 4, _ => 5 },
            EventKind.FindingFailed or EventKind.FindingReopened => 4,
            _ => 6
        };
        var host = string.IsNullOrWhiteSpace(e.Host) ? "-" : e.Host.Replace(' ', '_');
        var sd = e.FindingId is null ? "-" : $"[vera@32473 finding=\"{Sd(e.FindingId)}\" rating=\"{e.Rating}\" score=\"{e.Score}\" rule=\"{Sd(e.Rule ?? "")}\"]";
        var msg = e.FindingId is null ? $"{e.Label}: {e.Title}{(e.Detail is null ? "" : " · " + e.Detail)}" : $"{e.Label}: {e.FindingId} {e.Rating} {e.Title}{(e.Target is null ? "" : " · " + e.Target)}";
        return $"<{16 * 8 + sev}>1 {e.Time.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ} {host} vera - {e.Kind} {sd} {new string(msg.Select(c => char.IsControl(c) ? ' ' : c).ToArray())}";   // a line break in a file name must not start a second message
        static string Sd(string s) => new string(s.Where(c => !char.IsControl(c)).ToArray()).Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("]", "\\]");
    }

    private static string Clip(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";
}

/// <summary>Turns network and HTTP failures into one sentence a person can act on.</summary>
public static class Friendly
{
    public static string Status(HttpStatusCode code, string body)
    {
        var hint = (int)code switch
        {
            400 => "the request was refused as invalid (check project key, issue type, table or model name)",
            401 => "the credentials were rejected (check the key, token or password)",
            403 => "the account is not allowed to do this (check its permissions or the IP allow-list)",
            404 => "the address was not found (check the URL, project or model)",
            408 or 504 => "the server took too long to answer",
            413 => "the message was too large for the server",
            429 => "the server is rate-limiting; try again in a minute",
            >= 500 => "the server reported an error on its side",
            _ => "the server refused the request"
        };
        var detail = body.Length == 0 ? "" : " · " + (body.Length > 200 ? body[..200] + "…" : body).ReplaceLineEndings(" ");
        return $"HTTP {(int)code}: {hint}{detail}";
    }

    public static string Describe(Exception ex) => ex switch
    {
        HttpRequestException { StatusCode: not null } h => h.Message,
        HttpRequestException { InnerException: SocketException s } => Socket(s),
        HttpRequestException { InnerException: AuthenticationException } => "TLS failed: the server's certificate is not trusted by this machine",
        HttpRequestException h when h.InnerException is IOException => "The connection was dropped: check the address, port and any proxy",
        SocketException s => Socket(s),
        TaskCanceledException or OperationCanceledException => "No answer in time: check the address, the firewall and the proxy setting",
        SmtpException s => "Email server: " + s.Message,
        UriFormatException => "The address is not a valid URL (it should start with https://)",
        AuthenticationException => "TLS failed: the server's certificate is not trusted by this machine",
        _ => ex.Message
    };

    private static string Socket(SocketException s) => s.SocketErrorCode switch
    {
        SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain => "The server name could not be resolved (check the address and DNS)",
        SocketError.ConnectionRefused => "The server refused the connection (wrong port, or the service is not running)",
        SocketError.TimedOut => "No answer from the server (firewall or wrong address)",
        SocketError.NetworkUnreachable or SocketError.HostUnreachable => "The network path to the server is unavailable",
        _ => "Network error: " + s.Message
    };
}

