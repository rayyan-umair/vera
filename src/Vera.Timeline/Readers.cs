using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Vera.Core;

namespace Vera.Timeline;

/// <summary>Reads Linux timeline sources from the live host (or a fixture root).</summary>
public static class LinuxEventReader
{
    public static List<TimelineEvent> Read(string hostId, IReadOnlyList<Principal> principals, TimeSpan window, string root = "")
    {
        string P(string p) => root.Length == 0 ? p : Path.Combine(root, p.TrimStart('/'));
        var since = DateTimeOffset.UtcNow - window;
        var byUid = principals.Where(p => p.Kind == PrincipalKind.User).GroupBy(p => p.Uid?.ToString() ?? "").ToDictionary(g => g.Key, g => g.First().Name);
        var byName = principals.Where(p => p.Kind == PrincipalKind.User).GroupBy(p => p.Name).ToDictionary(g => g.Key, g => g.First().Id);
        var events = new List<TimelineEvent>();

        var audit = new List<string>();
        foreach (var f in new[] { "/var/log/audit/audit.log.1", "/var/log/audit/audit.log" })
            if (File.Exists(P(f))) try { audit.AddRange(File.ReadLines(P(f))); } catch (UnauthorizedAccessException) { }
        events.AddRange(AuditLogParser.Parse(hostId, audit, u => byUid.GetValueOrDefault(u)));

        var authFile = new[] { "/var/log/auth.log", "/var/log/secure" }.Select(P).FirstOrDefault(File.Exists);
        if (authFile is not null) try { events.AddRange(AuthLogParser.Parse(hostId, File.ReadLines(authFile), DateTimeOffset.UtcNow)); } catch (UnauthorizedAccessException) { }
        else if (root.Length == 0 && Run("journalctl", $"-o json --no-pager --since=@{since.ToUnixTimeSeconds()} SYSLOG_IDENTIFIER=sudo SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=su") is { } j)
            events.AddRange(JournalParser.Parse(hostId, j.Split('\n')));

        var wtmp = P("/var/log/wtmp");
        if (File.Exists(wtmp)) try { events.AddRange(WtmpParser.Parse(hostId, File.ReadAllBytes(wtmp))); } catch (UnauthorizedAccessException) { }

        foreach (var e in events) if (e.AccountId is null && e.Account is not null && byName.TryGetValue(e.Account, out var id)) e.AccountId = id;
        return events.Where(e => e.Time >= since).OrderBy(e => e.Time).ToList();
    }

    /// <summary>Follows /var/log/audit/audit.log for live tail. Yields new events until cancelled.</summary>
    public static async IAsyncEnumerable<TimelineEvent> Tail(string hostId, string path, Func<string, string?> uidName, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        fs.Seek(0, SeekOrigin.End);
        using var r = new StreamReader(fs);
        var pending = new List<string>();
        while (!ct.IsCancellationRequested)
        {
            var line = await r.ReadLineAsync(ct);
            if (line is null)
            {
                if (pending.Count > 0) { foreach (var e in AuditLogParser.Parse(hostId, pending, uidName)) yield return e; pending.Clear(); }
                try { await Task.Delay(500, ct); } catch (TaskCanceledException) { yield break; }
                continue;
            }
            pending.Add(line);
            if (line.Contains("type=PROCTITLE") || line.Contains("type=EOE")) { foreach (var e in AuditLogParser.Parse(hostId, pending, uidName)) yield return e; pending.Clear(); }
        }
    }

    private static string? Run(string file, string args)
    {
        try
        {
            var psi = new ProcessStartInfo(file, args) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            using var p = Process.Start(psi);
            if (p is null) return null;
            var o = p.StandardOutput.ReadToEndAsync();
            _ = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(60_000)) { try { p.Kill(true); } catch { } return null; }
            return p.ExitCode == 0 ? o.GetAwaiter().GetResult() : null;
        }
        catch { return null; }
    }
}

/// <summary>Reads the Windows Security log through wevtapi.dll (no NuGet dependency). Windows only.</summary>
public static class WindowsEventReader
{
    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern nint EvtQuery(nint session, string path, string query, int flags);
    [DllImport("wevtapi.dll", SetLastError = true)] private static extern bool EvtNext(nint resultSet, int count, [Out] nint[] events, int timeout, int flags, out int returned);
    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool EvtRender(nint context, nint fragment, int flags, int bufferSize, [Out] char[]? buffer, out int used, out int propertyCount);
    [DllImport("wevtapi.dll")] private static extern bool EvtClose(nint handle);

    private const int EvtQueryChannelPath = 0x1, EvtQueryReverseDirection = 0x200, EvtRenderEventXml = 1;

    public static List<TimelineEvent> Read(string hostId, TimeSpan window, string? objectPrefix = null, int max = 5000)
    {
        var list = new List<TimelineEvent>();
        if (!OperatingSystem.IsWindows()) return list;
        var ms = (long)window.TotalMilliseconds;
        var q = $"*[System[(EventID=4663 or EventID=4670 or EventID=4907 or EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= {ms}]]]";
        var h = EvtQuery(0, "Security", q, EvtQueryChannelPath | EvtQueryReverseDirection);
        if (h == 0) throw new InvalidOperationException($"EvtQuery failed ({Marshal.GetLastWin32Error()}): reading the Security log needs Administrators or Event Log Readers");
        try
        {
            var batch = new nint[64];
            while (list.Count < max && EvtNext(h, batch.Length, batch, 1000, 0, out var n) && n > 0)
            {
                for (var i = 0; i < n; i++)
                {
                    try
                    {
                        EvtRender(0, batch[i], EvtRenderEventXml, 0, null, out var used, out _);
                        var buf = new char[used / 2 + 1];
                        if (EvtRender(0, batch[i], EvtRenderEventXml, buf.Length * 2, buf, out used, out _))
                        {
                            var xml = new string(buf, 0, Math.Max(0, used / 2 - 1));
                            TimelineEvent? e;
                            try { e = WindowsEventXml.Parse(hostId, xml); }
                            catch (Exception ex) when (ex is System.Xml.XmlException or FormatException or NullReferenceException or ArgumentException) { continue; }   // one odd record must not cost the whole log
                            if (e is not null && (objectPrefix is null || e.Path is null || e.Path.StartsWith(objectPrefix, StringComparison.OrdinalIgnoreCase))) list.Add(e);
                        }
                    }
                    finally { EvtClose(batch[i]); }
                }
            }
        }
        finally { EvtClose(h); }
        return list;
    }
}
