using System.Net.Mail;
using System.Text.RegularExpressions;
using Vera.Core;
using Vera.Integrations;

namespace Vera.Setup;

/// <summary>A problem with one field. Errors block Apply; warnings are shown and allowed.</summary>
public sealed record Issue(string Step, string Field, string Message, bool Error = true);

/// <summary>Every rule the wizard enforces, in one place, so the GUI and unattended setup agree.</summary>
public static class Validator
{
    /// <param name="secretKnown">Whether a secret is available: entered in this session, already stored, or in the environment.</param>
    public static List<Issue> Check(VeraSettings s, Func<string, bool> secretKnown, bool windows)
    {
        var x = new List<Issue>();
        void E(string step, string field, string msg) => x.Add(new Issue(step, field, msg));
        void W(string step, string field, string msg) => x.Add(new Issue(step, field, msg, false));
        bool Full(string p) => windows ? Regex.IsMatch(p, @"^([A-Za-z]:\\|\\\\)") : p.StartsWith('/');
        bool LinuxFull(string p) => p.StartsWith('/');

        // organisation
        if (Blank(s.Organization.Name)) E("organization", "organization.name", "Enter the organisation name; it appears on every report");
        if (Blank(s.Organization.PreparedBy)) E("organization", "organization.preparedBy", "Enter who prepares the reports");
        if (!Blank(s.Organization.Email) && !IsEmail(s.Organization.Email)) E("organization", "organization.email", "This is not a valid email address");
        if (s.Mode is not ("local" or "workstation")) E("welcome", "mode", "Choose how VERA will be used");

        // storage
        foreach (var (field, p) in new[] { ("storage.database", s.Storage.Database), ("storage.evidence", s.Storage.Evidence), ("storage.bundles", s.Storage.Bundles) })
        {
            if (Blank(p)) { E("storage", field, "Required"); continue; }
            if (!Full(p)) { E("storage", field, windows ? @"Use a full path, such as D:\VERA\vera.db" : "Use a full path starting with /"); continue; }
            var c = PathCheck.Of(p, field != "storage.database");
            if (!c.Writable) E("storage", field, c.Message);
            else if (c.FreeBytes is < 2_000_000_000) W("storage", field, $"Only {c.FreeBytes / 1_000_000.0:N0} MB free; a full scan of a large server can need a few hundred MB per run");
        }
        if (!Blank(s.Storage.Database) && !s.Storage.Database.EndsWith(".db", StringComparison.OrdinalIgnoreCase)) W("storage", "storage.database", "The database file normally ends in .db");

        // scope
        for (var i = 0; i < s.Scope.Roots.Count; i++)
        {
            var r = s.Scope.Roots[i];
            if (!Full(r)) E("scope", $"scope.roots.{i}", $"{r}: use a full path");
            else if (!Directory.Exists(r)) W("scope", $"scope.roots.{i}", $"{r} does not exist on this computer");
        }
        if (s.Scope.Depth is < 1 or > 200) E("scope", "scope.depth", "Depth must be between 1 and 200, or empty for no limit");
        if (s.Mode == "workstation")
        {
            if (s.Scope.Remote.Count == 0) W("scope", "scope.remote", "No servers added yet; add them now or later");
            for (var i = 0; i < s.Scope.Remote.Count; i++)
            {
                var h = s.Scope.Remote[i];
                if (!Regex.IsMatch(h.Address, @"^[A-Za-z0-9._-]+@[A-Za-z0-9.\-:\[\]]+$")) E("scope", $"scope.remote.{i}.address", $"{(Blank(h.Address) ? "Server" : h.Address)}: write it as user@server");
                foreach (var r in h.Roots.Where(r => !LinuxFull(r))) E("scope", $"scope.remote.{i}.roots", $"{r}: remote folders are Linux paths starting with /");
            }
            if (s.Scope.Remote.Select(h => h.Name.ToLowerInvariant()).Where(n => n.Length > 0).GroupBy(n => n).Any(g => g.Count() > 1)) E("scope", "scope.remote", "Two servers have the same name");
        }

        // classification
        for (var i = 0; i < s.Classification.Count; i++)
        {
            var c = s.Classification[i];
            var thisHost = c.Host.Length == 0 || c.Host.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase);
            if (Blank(c.Path)) E("data", $"classification.{i}.path", "Enter a folder");
            else if (thisHost ? !Full(c.Path) : !(Full(c.Path) || LinuxFull(c.Path))) E("data", $"classification.{i}.path", $"{c.Path}: use a full path");
            if (c.Level == Classification.Unclassified) E("data", $"classification.{i}.level", "Choose a level");
            if (!Blank(c.Owner) && c.Owner!.Contains('@') && !IsEmail(c.Owner)) W("data", $"classification.{i}.owner", $"{c.Owner} does not look like an email address");
        }
        var cmp = windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        foreach (var dup in s.Classification.GroupBy(c => c.Host + "|" + c.Path.TrimEnd('/', '\\'), cmp).Where(g => g.Count() > 1))
            E("data", "classification", $"{dup.First().Path} is listed twice");

        // policy
        if (s.Policy.DormantDays is < 7 or > 3650) E("policy", "policy.dormantDays", "Between 7 and 3650 days");
        if (s.Policy.ReviewMaxAgeDays is < 7 or > 3650) E("policy", "policy.reviewMaxAgeDays", "Between 7 and 3650 days");
        if (s.Policy.PrivilegedThreshold is < 0 or > 1000) E("policy", "policy.privilegedThreshold", "Between 0 and 1000");

        // AI
        var ai = s.Ai;
        if (ai.Enabled)
        {
            if (ai.Provider is not ("anthropic" or "openai" or "azure-openai" or "openai-compatible")) E("ai", "ai.provider", "Choose a provider");
            if (!Uri.TryCreate(ai.Endpoint, UriKind.Absolute, out var u) || u.Scheme is not ("https" or "http")) E("ai", "ai.endpoint", "Enter the full endpoint URL");
            else if (u.Scheme == "http" && !IsPrivate(u.Host)) E("ai", "ai.endpoint", "Use https for a provider on the internet; plain http is allowed only for a server on this computer or network");
            else if (ai.Provider == "azure-openai" && u.Host.StartsWith("YOUR-", StringComparison.OrdinalIgnoreCase)) E("ai", "ai.endpoint", "Replace YOUR-RESOURCE and YOUR-DEPLOYMENT with your Azure values");
            if (Blank(ai.Model) && ai.Provider != "azure-openai") E("ai", "ai.model", "Enter the model name");
            if (ai.NeedsKey && !secretKnown("ai.apiKey") && Environment.GetEnvironmentVariable(ai.ApiKeyEnv ?? "VERA_AI_KEY") is not { Length: > 0 })
                E("ai", "ai.apiKey", "Enter the API key");
            if (ai.MaxTokens is < 100 or > 8000) E("ai", "ai.maxTokens", "Between 100 and 8000");
            if (ai.Uses.Count == 0) W("ai", "ai.uses", "No uses ticked: the assistant will not be asked anything");
        }

        // network and integrations
        if (s.Network.Proxy == "custom" && !Uri.TryCreate(s.Network.ProxyUrl, UriKind.Absolute, out _)) E("integrations", "network.proxyUrl", "Enter the proxy URL, such as http://proxy.corp:8080");
        if (s.Network.TimeoutSeconds is < 5 or > 300) E("integrations", "network.timeoutSeconds", "Between 5 and 300 seconds");
        for (var i = 0; i < s.Integrations.Count; i++) CheckIntegration(s.Integrations[i], $"integrations.{i}", secretKnown, x);
        if (s.Integrations.Select(i => i.Name.Trim().ToLowerInvariant()).Where(n => n.Length > 0).GroupBy(n => n).Any(g => g.Count() > 1))
            E("integrations", "integrations", "Two integrations have the same name");

        // reports
        if (s.Reports.Sign && !Blank(s.Reports.SigningKey))
        {
            if (!Full(s.Reports.SigningKey)) E("reports", "reports.signingKey", "Use a full path");
            else if (File.Exists(s.Reports.SigningKey))
            {
                try { using var k = System.Security.Cryptography.ECDsa.Create(); k.ImportFromPem(File.ReadAllText(s.Reports.SigningKey)); }
                catch (Exception) { E("reports", "reports.signingKey", "This file is not a PEM private key VERA can use (EC P-256)"); }
            }
        }

        // schedule
        if (s.Schedule.Enabled)
        {
            if (!Regex.IsMatch(s.Schedule.Time, @"^([01]\d|2[0-3]):[0-5]\d$")) E("schedule", "schedule.time", "Use 24-hour time, such as 02:00");
            if (s.Schedule.Frequency is not ("daily" or "weekly" or "monthly")) E("schedule", "schedule.frequency", "Choose daily, weekly or monthly");
            if (s.Schedule.Frequency == "monthly" && s.Schedule.DayOfMonth is < 1 or > 28) E("schedule", "schedule.dayOfMonth", "Choose a day from 1 to 28 so every month has it");
            if (!SetupPaths.Elevated) W("schedule", "schedule.enabled", "Setup is not running as administrator/root: the schedule files are written, and you run one command to install them");
            if (SetupPaths.VeraExecutable() is null) E("schedule", "schedule.enabled", "The vera program was not found next to this one; a schedule needs it");
        }
        return x;
    }

    private static void CheckIntegration(IntegrationOptions i, string f, Func<string, bool> secretKnown, List<Issue> x)
    {
        void E(string field, string msg) => x.Add(new Issue("integrations", $"{f}.{field}", $"{Label(i)}: {msg}"));
        void W(string field, string msg) => x.Add(new Issue("integrations", $"{f}.{field}", $"{Label(i)}: {msg}", false));
        if (Blank(i.Name)) E("name", "give it a name");
        var secret = i.Secret is { } n && secretKnown(n);
        bool Url(bool httpsOnly = true)
        {
            if (!Uri.TryCreate(i.Url, UriKind.Absolute, out var u) || u.Scheme is not ("https" or "http")) { E("url", "enter the full URL"); return false; }
            if (httpsOnly && u.Scheme == "http") W("url", "this address is not encrypted (http); use https if the system supports it");
            return true;
        }
        switch (i.Kind)
        {
            case IntegrationKind.Slack:
                if (Url() && !i.Url!.Contains("hooks.slack.com", StringComparison.OrdinalIgnoreCase)) W("url", "Slack incoming-webhook URLs start with https://hooks.slack.com/");
                break;
            case IntegrationKind.Teams: Url(); break;
            case IntegrationKind.Webhook: Url(); break;
            case IntegrationKind.SplunkHec:
                Url();
                if (!secret) E("secret", "enter the HEC token");
                break;
            case IntegrationKind.Syslog:
                if (Blank(i.Host)) E("host", "enter the syslog server");
                if (i.Port is < 1 or > 65535) E("port", "port between 1 and 65535");
                if (i.Protocol is not ("udp" or "tcp" or "tls")) E("protocol", "choose udp, tcp or tls");
                if (i.Protocol == "udp") W("protocol", "UDP can lose messages without notice; prefer tcp or tls");
                break;
            case IntegrationKind.Email:
                if (Blank(i.SmtpHost)) E("smtpHost", "enter the SMTP server");
                if (i.SmtpPort is < 1 or > 65535) E("smtpPort", "port between 1 and 65535");
                if (i.SmtpPort == 465) E("smtpPort", "port 465 (implicit TLS) is not supported; use 587 with STARTTLS");
                if (!IsEmail(i.From)) E("from", "enter a valid sender address");
                if (i.To.Count == 0) E("to", "add at least one recipient");
                foreach (var t in i.To.Where(t => !IsEmail(t))) E("to", $"{t} is not a valid address");
                if (!Blank(i.Username) && !secret) E("secret", "enter the SMTP password");
                if (!i.StartTls) W("startTls", "without STARTTLS the password and findings travel unencrypted");
                break;
            case IntegrationKind.Jira:
                Url();
                if (Blank(i.ProjectKey) || !Regex.IsMatch(i.ProjectKey!, "^[A-Z][A-Z0-9_]+$")) E("projectKey", "enter the project key in capitals, such as SEC");
                if (Blank(i.IssueType)) E("issueType", "enter the issue type, such as Task or Bug");
                if (!secret) E("secret", Blank(i.Username) ? "enter the personal access token" : "enter the API token");
                break;
            case IntegrationKind.ServiceNow:
                if (Url() && !i.Url!.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) E("url", "ServiceNow instances use https");
                if (Blank(i.Username)) E("username", "enter the integration user");
                if (!secret) E("secret", "enter the password");
                if (Blank(i.Table) || !Regex.IsMatch(i.Table, "^[a-z0-9_]+$")) E("table", "enter a table name, such as incident or sn_si_incident");
                break;
        }
        if (i.IsTicketing && i.MaxTickets is < 1 or > 500) E("maxTickets", "between 1 and 500 tickets per run");
    }

    private static string Label(IntegrationOptions i) => Blank(i.Name) ? i.Kind.ToString() : i.Name;
    private static bool Blank(string? s) => string.IsNullOrWhiteSpace(s);

    public static bool IsEmail(string? s)
    {
        if (Blank(s) || !s!.Contains('@')) return false;
        try { return new MailAddress(s).Address == s.Trim(); } catch (FormatException) { return false; }
    }

    private static bool IsPrivate(string host)
    {
        if (host is "localhost" or "127.0.0.1" or "::1" or "[::1]" || host.EndsWith(".local") || host.EndsWith(".internal") || host.EndsWith(".lan")) return true;
        if (!System.Net.IPAddress.TryParse(host.Trim('[', ']'), out var ip)) return !host.Contains('.');
        var b = ip.GetAddressBytes();
        return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && (b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || b[0] == 127);
    }
}
