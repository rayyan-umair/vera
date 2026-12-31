using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Vera.Core;

namespace Vera.Timeline;

/// <summary>Linux audit log (/var/log/audit/audit.log). Groups records by event serial and reads SYSCALL + PATH, USER_CMD and login records.</summary>
public static class AuditLogParser
{
    private static readonly Regex Head = new(@"type=(\w+) msg=audit\((\d+)\.(\d+):(\d+)\):\s*(.*)$", RegexOptions.Compiled);
    private static readonly Regex Field = new(@"(\w+)=(""[^""]*""|'[^']*'|\S+)", RegexOptions.Compiled);

    public static DateTimeOffset? TimeOf(string line)
    {
        var m = Head.Match(line);
        return m.Success ? DateTimeOffset.FromUnixTimeSeconds(long.Parse(m.Groups[2].Value)) : null;
    }

    public static List<TimelineEvent> Parse(string hostId, IEnumerable<string> lines, Func<string, string?> uidName)
    {
        var groups = new Dictionary<string, List<(string type, DateTimeOffset t, Dictionary<string, string> f)>>();
        var order = new List<string>();
        foreach (var line in lines)
        {
            var m = Head.Match(line);
            if (!m.Success) continue;
            var serial = m.Groups[4].Value;
            var t = DateTimeOffset.FromUnixTimeSeconds(long.Parse(m.Groups[2].Value)).AddMilliseconds(int.Parse(m.Groups[3].Value));
            var f = new Dictionary<string, string>();
            var body = m.Groups[5].Value;
            var gs = body.IndexOf('\u001d');            // enriched fields (ARCH=, SYSCALL=, AUID=…) follow a GS separator
            if (gs >= 0) body = body[..gs];
            foreach (Match fm in Field.Matches(body)) f[fm.Groups[1].Value] = Unquote(fm.Groups[1].Value, fm.Groups[2].Value);
            // user-space records (USER_CMD, USER_AUTH, USER_LOGIN…) carry their details inside msg='…'
            if (f.TryGetValue("msg", out var inner) && inner.Contains('='))
                foreach (Match fm in Field.Matches(inner)) f.TryAdd(fm.Groups[1].Value, Unquote(fm.Groups[1].Value, fm.Groups[2].Value));
            if (!groups.TryGetValue(serial, out var g)) { groups[serial] = g = new(); order.Add(serial); }
            g.Add((m.Groups[1].Value, t, f));
        }
        var events = new List<TimelineEvent>();
        foreach (var s in order)
        {
            var g = groups[s];
            var sys = g.FirstOrDefault(r => r.type == "SYSCALL");
            if (sys.f is not null)
            {
                var items = g.Where(r => r.type == "PATH").Select(r => r.f).ToList();
                var target = items.LastOrDefault(r => r.GetValueOrDefault("nametype") is "NORMAL" or "CREATE" or "DELETE" or null);
                var parent = items.FirstOrDefault(r => r.GetValueOrDefault("nametype") == "PARENT")?.GetValueOrDefault("name");
                var name = target?.GetValueOrDefault("name");
                var cwd = g.FirstOrDefault(r => r.type == "CWD").f?.GetValueOrDefault("cwd");
                var relativeToDirFd = sys.f.GetValueOrDefault("a0") is { } a0 && a0 != "ffffff9c" && sys.f.GetValueOrDefault("syscall") is "257" or "263" or "268" or "260" or "264" or "316";
                string? path = null;
                if (name is not null && name.StartsWith('/')) path = name;
                else if (name is not null && parent is not null && parent.StartsWith('/')) path = parent.TrimEnd('/') + "/" + name;
                else if (name is not null && !relativeToDirFd && cwd is not null && cwd.StartsWith('/')) path = cwd.TrimEnd('/') + "/" + name;
                else if (parent is not null && parent.StartsWith('/')) path = parent;
                var auid = sys.f.GetValueOrDefault("auid");
                var uid = sys.f.GetValueOrDefault("uid");
                var who = auid is not null and not "4294967295" and not "unset" ? auid : uid;
                var who2 = who is null ? null : uidName(who) ?? who;
                var comm = sys.f.GetValueOrDefault("comm") ?? "?";
                var ok = sys.f.GetValueOrDefault("success") != "no";
                var key = sys.f.GetValueOrDefault("key");
                events.Add(new TimelineEvent
                {
                    HostId = hostId, Path = path, AccountId = who is null ? null : "uid:" + who, Account = who2, Time = sys.t,
                    Source = TimelineSource.Auditd, Confidence = Confidence.Exact,
                    EventType = Verb(comm, sys.f.GetValueOrDefault("syscall")),
                    Detail = $"{who2 ?? "?"} ran {comm} ({sys.f.GetValueOrDefault("exe") ?? "?"}){(ok ? "" : " and it failed")}{(key is null or "(null)" ? "" : $"; audit rule {key}")}" +
                             (uid is not null && uid != who ? $"; acting uid {uidName(uid) ?? uid}" : "")
                });
                continue;
            }
            var cmd = g.FirstOrDefault(r => r.type == "USER_CMD");
            if (cmd.f is not null)
            {
                var auid = cmd.f.GetValueOrDefault("auid") is { } au and not "4294967295" and not "unset" ? au : cmd.f.GetValueOrDefault("uid");
                var name = auid is null ? null : uidName(auid) ?? auid;
                events.Add(new TimelineEvent
                {
                    HostId = hostId, AccountId = auid is null ? null : "uid:" + auid, Account = name, Time = cmd.t, Source = TimelineSource.Auditd, Confidence = Confidence.Exact,
                    EventType = "sudo", Detail = $"{name} ran via sudo: {cmd.f.GetValueOrDefault("cmd")} (in {cmd.f.GetValueOrDefault("cwd")}, {cmd.f.GetValueOrDefault("res")})"
                });
                continue;
            }
            var login = g.FirstOrDefault(r => r.type is "USER_LOGIN" or "USER_AUTH");
            if (login.f is not null)
            {
                var acct = login.f.GetValueOrDefault("acct");
                if (acct is null) continue;
                events.Add(new TimelineEvent
                {
                    HostId = hostId, Account = acct, Time = login.t, Source = TimelineSource.Auditd, Confidence = Confidence.Exact,
                    EventType = login.type == "USER_LOGIN" ? "login" : "authentication",
                    Detail = $"{acct} {(login.type == "USER_LOGIN" ? "logged in" : "authenticated")} with {Path.GetFileName(login.f.GetValueOrDefault("exe") ?? "?")}{(login.f.GetValueOrDefault("addr") is { } ad and not "?" ? " from " + ad : "")}: {login.f.GetValueOrDefault("res")}"
                });
            }
        }
        return events;
    }

    private static string Verb(string comm, string? syscall) => comm switch
    {
        "chmod" or "setfacl" => "permissions changed",
        "chown" or "chgrp" => "owner changed",
        "chattr" => "attributes changed",
        "rm" or "unlink" => "deleted",
        "bash" or "sh" or "tee" or "cp" or "vim" or "vi" or "nano" => "written",
        "mv" => "moved",
        _ => syscall switch
        {
            "90" or "91" or "268" => "permissions changed",
            "92" or "93" or "94" or "260" => "owner changed",
            "87" or "263" => "deleted",
            "82" or "264" or "316" => "moved",
            "2" or "257" or "85" or "76" or "77" or "437" => "written",
            "188" or "189" or "190" => "attributes changed",
            _ => "accessed"
        }
    };

    /// <summary>Fields auditd hex-encodes when the value is untrusted (contains spaces, quotes or control characters).</summary>
    private static readonly HashSet<string> HexFields = new() { "name", "cwd", "comm", "exe", "cmd", "proctitle", "acct", "data", "path", "key" };

    private static string Unquote(string key, string v)
    {
        if (v.Length >= 2 && (v[0] == '"' || v[0] == '\'')) return v[1..^1];
        if (HexFields.Contains(key) && v.Length >= 2 && v.Length % 2 == 0 && Regex.IsMatch(v, "^[0-9A-F]+$"))
        {
            try { return Encoding.UTF8.GetString(Convert.FromHexString(v)); } catch { }
        }
        return v;
    }
}

/// <summary>sudo, su and sshd messages, from /var/log/auth.log, /var/log/secure or journald.</summary>
public static class AuthMessages
{
    private static readonly Regex Sudo = new(@"^\s*(\S+)\s*:\s*(?:(.*?)\s*;\s*)?TTY=([^;]+)\s*;\s*PWD=([^;]+)\s*;\s*USER=([^;]+)\s*;\s*COMMAND=(.*)$", RegexOptions.Compiled);
    private static readonly Regex Accepted = new(@"^Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2)?(?::\s*(\S+)\s+(\S+))?", RegexOptions.Compiled);
    private static readonly Regex Failed = new(@"^Failed (\S+) for (invalid user )?(\S+) from (\S+)", RegexOptions.Compiled);
    private static readonly Regex Su = new(@"^\(to (\S+)\) (\S+) on (\S+)|^pam_unix\(su(?:-l)?:session\): session opened for user (\S+?)(?:\(uid=\d+\))? by (\S+?)(?:\(uid=\d+\))?$", RegexOptions.Compiled);

    public static TimelineEvent? FromMessage(string hostId, string ident, string msg, DateTimeOffset t, TimelineSource source)
    {
        if (ident == "sudo")
        {
            var m = Sudo.Match(msg);
            if (!m.Success) return null;
            var failed = m.Groups[2].Value.Contains("incorrect password") || m.Groups[2].Value.Contains("NOT in sudoers") || m.Groups[2].Value.Contains("not allowed");
            return new TimelineEvent
            {
                HostId = hostId, Account = m.Groups[1].Value, Time = t, Source = source, Confidence = Confidence.Exact,
                EventType = failed ? "sudo refused" : "sudo", Detail = $"{m.Groups[1].Value} ran as {m.Groups[5].Value.Trim()}: {m.Groups[6].Value.Trim()} (in {m.Groups[4].Value.Trim()}){(failed ? " — " + m.Groups[2].Value.Trim() : "")}"
            };
        }
        if (ident is "sshd" or "sshd-session")   // OpenSSH 9.8 split the per-connection part into sshd-session
        {
            var a = Accepted.Match(msg);
            if (a.Success)
                return new TimelineEvent
                {
                    HostId = hostId, Account = a.Groups[2].Value, Time = t, Source = source, Confidence = Confidence.Exact, EventType = "ssh login",
                    Detail = $"{a.Groups[2].Value} logged in over SSH with {a.Groups[1].Value} from {a.Groups[3].Value}{(a.Groups[5].Success ? $" (key {a.Groups[4].Value} {a.Groups[5].Value})" : "")}"
                };
            var f = Failed.Match(msg);
            if (f.Success)
                return new TimelineEvent
                {
                    HostId = hostId, Account = f.Groups[3].Value, Time = t, Source = source, Confidence = Confidence.Exact, EventType = "ssh login failed",
                    Detail = $"Failed {f.Groups[1].Value} for {(f.Groups[2].Success ? "unknown user " : "")}{f.Groups[3].Value} from {f.Groups[4].Value}"
                };
        }
        if (ident is "su" or "su-l")
        {
            var s = Su.Match(msg);
            if (s.Success)
            {
                var target = s.Groups[1].Success ? s.Groups[1].Value : s.Groups[4].Value;
                var by = s.Groups[2].Success ? s.Groups[2].Value : s.Groups[5].Value;
                return new TimelineEvent { HostId = hostId, Account = by, Time = t, Source = source, Confidence = Confidence.Exact, EventType = "su", Detail = $"{by} switched to {target} with su" };
            }
        }
        return null;
    }
}

/// <summary>Classic syslog and RFC 3339 auth.log lines.</summary>
public static class AuthLogParser
{
    private static readonly Regex Rfc = new(@"^(\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d))\s+\S+\s+([\w\-.]+)(?:\[\d+\])?:\s(.*)$", RegexOptions.Compiled);
    private static readonly Regex Bsd = new(@"^(\w{3}\s+\d+\s+\d\d:\d\d:\d\d)\s+\S+\s+([\w\-.]+)(?:\[\d+\])?:\s(.*)$", RegexOptions.Compiled);

    /// <summary>Lines without a year or zone are in the server's local time; a date later than now belongs to last year.</summary>
    public static List<TimelineEvent> Parse(string hostId, IEnumerable<string> lines, DateTimeOffset now, TimeZoneInfo? zone = null)
    {
        zone ??= TimeZoneInfo.Local;
        var list = new List<TimelineEvent>();
        foreach (var line in lines)
        {
            DateTimeOffset t; string ident, msg;
            var m = Rfc.Match(line);
            if (m.Success) { t = DateTimeOffset.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture); ident = m.Groups[2].Value; msg = m.Groups[3].Value; }
            else
            {
                m = Bsd.Match(line);
                if (!m.Success) continue;
                if (!DateTime.TryParseExact($"{now.Year} {Regex.Replace(m.Groups[1].Value, @"\s+", " ")}", "yyyy MMM d HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt)
                    && !DateTime.TryParseExact($"{now.Year - 1} {Regex.Replace(m.Groups[1].Value, @"\s+", " ")}", "yyyy MMM d HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out dt)) continue;   // Feb 29
                t = new DateTimeOffset(dt, zone.GetUtcOffset(dt)).ToUniversalTime();
                if (t > now.AddDays(1)) t = new DateTimeOffset(dt.AddYears(-1), zone.GetUtcOffset(dt.AddYears(-1))).ToUniversalTime();
                ident = m.Groups[2].Value; msg = m.Groups[3].Value;
            }
            if (AuthMessages.FromMessage(hostId, ident, msg, t, TimelineSource.AuthLog) is { } e) list.Add(e);
        }
        return list;
    }
}

/// <summary>journalctl -o json output, one object per line.</summary>
public static class JournalParser
{
    public static List<TimelineEvent> Parse(string hostId, IEnumerable<string> lines)
    {
        var list = new List<TimelineEvent>();
        foreach (var line in lines)
        {
            if (line.Length < 2 || line[0] != '{') continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                var r = doc.RootElement;
                var ident = r.TryGetProperty("SYSLOG_IDENTIFIER", out var i) ? i.GetString() ?? "" : r.TryGetProperty("_COMM", out var c) ? c.GetString() ?? "" : "";
                if (!r.TryGetProperty("MESSAGE", out var msgE) || msgE.ValueKind != JsonValueKind.String) continue;
                var usec = long.Parse(r.GetProperty("__REALTIME_TIMESTAMP").GetString()!);
                var t = DateTimeOffset.FromUnixTimeMilliseconds(usec / 1000);
                if (AuthMessages.FromMessage(hostId, ident, msgE.GetString()!, t, TimelineSource.Journald) is { } e) list.Add(e);
            }
            catch (JsonException) { }
        }
        return list;
    }
}

/// <summary>/var/log/wtmp: 384-byte utmp records. Type 7 = login, 8 = logout.</summary>
public static class WtmpParser
{
    public const int RecordSize = 384;

    public static List<TimelineEvent> Parse(string hostId, ReadOnlySpan<byte> data)
    {
        var list = new List<TimelineEvent>();
        for (var off = 0; off + RecordSize <= data.Length; off += RecordSize)
        {
            var r = data.Slice(off, RecordSize);
            var type = BitConverter.ToInt16(r);
            if (type != 7) continue;
            var line = CStr(r.Slice(8, 32));
            var user = CStr(r.Slice(44, 32));
            var host = CStr(r.Slice(76, 256));
            var sec = BitConverter.ToInt32(r.Slice(340, 4));
            list.Add(new TimelineEvent
            {
                HostId = hostId, Account = user, Time = DateTimeOffset.FromUnixTimeSeconds(sec), Source = TimelineSource.Wtmp, Confidence = Confidence.Exact,
                EventType = "login session", Detail = $"{user} logged in on {line}{(host.Length > 0 ? " from " + host : "")}"
            });
        }
        return list;
    }

    private static string CStr(ReadOnlySpan<byte> s)
    {
        var n = s.IndexOf((byte)0);
        return Encoding.UTF8.GetString(n < 0 ? s : s[..n]);
    }

    /// <summary>Builds one record; used by tests and the lab fixture.</summary>
    public static byte[] Record(short type, string line, string user, string host, int sec)
    {
        var b = new byte[RecordSize];
        BitConverter.GetBytes(type).CopyTo(b, 0);
        Encoding.UTF8.GetBytes(line).AsSpan(0, Math.Min(line.Length, 31)).CopyTo(b.AsSpan(8));
        Encoding.UTF8.GetBytes(user).AsSpan(0, Math.Min(user.Length, 31)).CopyTo(b.AsSpan(44));
        Encoding.UTF8.GetBytes(host).AsSpan(0, Math.Min(host.Length, 255)).CopyTo(b.AsSpan(76));
        BitConverter.GetBytes(sec).CopyTo(b, 340);
        return b;
    }
}

/// <summary>Windows Security log events rendered as XML (EvtRender / Get-WinEvent ToXml()).</summary>
public static class WindowsEventXml
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    public static TimelineEvent? Parse(string hostId, string xml)
    {
        var x = XDocument.Parse(xml);
        var sys = x.Root!.Element(Ns + "System")!;
        var id = (int?)sys.Element(Ns + "EventID") ?? 0;
        var time = DateTimeOffset.Parse(sys.Element(Ns + "TimeCreated")!.Attribute("SystemTime")!.Value, CultureInfo.InvariantCulture);
        var data = x.Root.Element(Ns + "EventData")?.Elements(Ns + "Data").GroupBy(d => (string?)d.Attribute("Name") ?? "").ToDictionary(g => g.Key, g => g.First().Value) ?? new();
        var user = $"{data.GetValueOrDefault("SubjectDomainName")}\\{data.GetValueOrDefault("SubjectUserName")}".Trim('\\');
        var obj = data.GetValueOrDefault("ObjectName");
        var proc = data.GetValueOrDefault("ProcessName");
        var (type, detail) = id switch
        {
            4663 => ("accessed", $"{user} used {AccessList(data.GetValueOrDefault("AccessList"), data.GetValueOrDefault("AccessMask"))} through {Path.GetFileName(proc ?? "?")}"),
            4670 => ("permissions changed", $"{user} changed permissions with {Path.GetFileName(proc ?? "?")}: {data.GetValueOrDefault("OldSd")} → {data.GetValueOrDefault("NewSd")}"),
            4907 => ("auditing changed", $"{user} changed auditing settings: {data.GetValueOrDefault("OldSd")} → {data.GetValueOrDefault("NewSd")}"),
            4624 => ("logon", $"{data.GetValueOrDefault("TargetDomainName")}\\{data.GetValueOrDefault("TargetUserName")} logged on (type {data.GetValueOrDefault("LogonType")}) from {data.GetValueOrDefault("IpAddress")}"),
            4625 => ("logon failed", $"Failed logon for {data.GetValueOrDefault("TargetUserName")} from {data.GetValueOrDefault("IpAddress")}"),
            _ => ("", "")
        };
        if (type.Length == 0) return null;
        // in a logon event the subject is the service that asked (often SYSTEM); the account is the target
        var logon = id is 4624 or 4625;
        if (logon) user = $"{data.GetValueOrDefault("TargetDomainName")}\\{data.GetValueOrDefault("TargetUserName")}".Trim('\\');
        return new TimelineEvent
        {
            HostId = hostId, Path = obj, AccountId = data.GetValueOrDefault(logon ? "TargetUserSid" : "SubjectUserSid"), Account = user, Time = time,
            Source = TimelineSource.WindowsSecurityLog, Confidence = Confidence.Exact, EventType = type, Detail = $"Event {id}: {detail}"
        };
    }

    private static string AccessList(string? list, string? mask)
    {
        var names = new Dictionary<string, string>
        {
            ["%%4416"] = "ReadData", ["%%4417"] = "WriteData", ["%%4418"] = "AppendData", ["%%4419"] = "ReadEA", ["%%4420"] = "WriteEA",
            ["%%4421"] = "Execute", ["%%4422"] = "DeleteChild", ["%%4423"] = "ReadAttributes", ["%%4424"] = "WriteAttributes",
            ["%%1537"] = "DELETE", ["%%1538"] = "READ_CONTROL", ["%%1539"] = "WRITE_DAC", ["%%1540"] = "WRITE_OWNER"
        };
        if (string.IsNullOrWhiteSpace(list)) return mask ?? "access";
        return string.Join(", ", list.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(t => names.GetValueOrDefault(t, t)));
    }
}
