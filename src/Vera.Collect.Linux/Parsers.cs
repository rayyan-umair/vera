using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Vera.Core;

namespace Vera.Collect.Linux;

/// <summary>Pure parsers for Linux on-disk formats. No I/O; every one is unit-tested against real tool output.</summary>
public static class Parsers
{
    // ───── POSIX ACL extended attribute (system.posix_acl_access / _default) ─────
    public const ushort ACL_USER_OBJ = 0x01, ACL_USER = 0x02, ACL_GROUP_OBJ = 0x04, ACL_GROUP = 0x08, ACL_MASK = 0x10, ACL_OTHER = 0x20;

    public static List<PermissionEntry> ParseAcl(ReadOnlySpan<byte> x, bool isDefault)
    {
        var list = new List<PermissionEntry>();
        if (x.Length < 4 || BinaryPrimitives.ReadUInt32LittleEndian(x) != 2) return list;
        var ord = 0;
        for (var i = 4; i + 8 <= x.Length; i += 8)
        {
            var tag = BinaryPrimitives.ReadUInt16LittleEndian(x[i..]);
            var perm = BinaryPrimitives.ReadUInt16LittleEndian(x[(i + 2)..]);
            var id = BinaryPrimitives.ReadUInt32LittleEndian(x[(i + 4)..]);
            var (kind, pid) = tag switch
            {
                ACL_USER_OBJ => (EntryKind.UserObj, "owner"),
                ACL_USER => (EntryKind.User, $"uid:{id}"),
                ACL_GROUP_OBJ => (EntryKind.GroupObj, "group"),
                ACL_GROUP => (EntryKind.Group, $"gid:{id}"),
                ACL_MASK => (EntryKind.Mask, "mask"),
                ACL_OTHER => (EntryKind.Other, "other"),
                _ => (EntryKind.Other, "?")
            };
            if (pid == "?") continue;
            list.Add(new PermissionEntry { Ordinal = ord++, Kind = kind, PrincipalId = pid, Bits = (uint)(perm & 7), IsDefault = isDefault });
        }
        return list;
    }

    public static List<PermissionEntry> FromMode(int mode, string ownerId, string groupId) => new()
    {
        new() { Ordinal = 0, Kind = EntryKind.UserObj, PrincipalId = ownerId, Bits = (uint)((mode >> 6) & 7) },
        new() { Ordinal = 1, Kind = EntryKind.GroupObj, PrincipalId = groupId, Bits = (uint)((mode >> 3) & 7) },
        new() { Ordinal = 2, Kind = EntryKind.Other, PrincipalId = "linux:other", Bits = (uint)(mode & 7) },
    };

    /// <summary>getfacl-style text for evidence.</summary>
    public static string AclText(IEnumerable<PermissionEntry> entries, Func<string, string> name)
    {
        var sb = new StringBuilder();
        foreach (var e in entries)
        {
            var pre = e.IsDefault ? "default:" : "";
            sb.Append(pre).Append(e.Kind switch
            {
                EntryKind.UserObj => "user::",
                EntryKind.User => $"user:{name(e.PrincipalId)}:",
                EntryKind.GroupObj => "group::",
                EntryKind.Group => $"group:{name(e.PrincipalId)}:",
                EntryKind.Mask => "mask::",
                _ => "other::"
            }).Append(Modes.Rwx(e.Bits)).Append('\n');
        }
        return sb.ToString().TrimEnd();
    }

    // ───── file capabilities (security.capability) ─────
    public static readonly string[] CapNames =
    {
        "cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid", "cap_kill", "cap_setgid", "cap_setuid",
        "cap_setpcap", "cap_linux_immutable", "cap_net_bind_service", "cap_net_broadcast", "cap_net_admin", "cap_net_raw", "cap_ipc_lock",
        "cap_ipc_owner", "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace", "cap_sys_pacct", "cap_sys_admin",
        "cap_sys_boot", "cap_sys_nice", "cap_sys_resource", "cap_sys_time", "cap_sys_tty_config", "cap_mknod", "cap_lease",
        "cap_audit_write", "cap_audit_control", "cap_setfcap", "cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm",
        "cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf", "cap_checkpoint_restore"
    };

    /// <summary>Renders like getcap: "cap_net_raw=ep", "cap_chown,cap_setuid=eip".</summary>
    public static string? ParseCaps(ReadOnlySpan<byte> x)
    {
        if (x.Length < 12) return null;
        var magic = BinaryPrimitives.ReadUInt32LittleEndian(x);
        var rev = magic & 0xFF000000;
        var effective = (magic & 1) != 0;
        ulong perm = BinaryPrimitives.ReadUInt32LittleEndian(x[4..]), inh = BinaryPrimitives.ReadUInt32LittleEndian(x[8..]);
        if (rev >= 0x02000000 && x.Length >= 20)
        {
            perm |= (ulong)BinaryPrimitives.ReadUInt32LittleEndian(x[12..]) << 32;
            inh |= (ulong)BinaryPrimitives.ReadUInt32LittleEndian(x[16..]) << 32;
        }
        var all = perm | inh;
        if (all == 0) return null;
        var names = new List<string>();
        for (var i = 0; i < 64; i++)
            if ((all & (1UL << i)) != 0) names.Add(i < CapNames.Length ? CapNames[i] : $"cap_{i}");
        var flags = (effective ? "e" : "") + (inh != 0 ? "i" : "") + (perm != 0 ? "p" : "");
        return $"{string.Join(",", names)}={flags}";
    }

    public static ExecFormat Magic(ReadOnlySpan<byte> b) =>
        b.Length >= 4 && b[0] == 0x7F && b[1] == (byte)'E' && b[2] == (byte)'L' && b[3] == (byte)'F' ? ExecFormat.Elf :
        b.Length >= 2 && b[0] == (byte)'M' && b[1] == (byte)'Z' ? ExecFormat.Pe :
        b.Length >= 2 && b[0] == (byte)'#' && b[1] == (byte)'!' ? ExecFormat.Script : ExecFormat.None;

    // ───── /proc/self/mountinfo ─────
    public static List<MountInfo> ParseMountInfo(string text)
    {
        var list = new List<MountInfo>();
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = line.Split(' ');
            var dash = Array.IndexOf(parts, "-");
            if (parts.Length < 10 || dash < 6) continue;
            list.Add(new MountInfo
            {
                Mountpoint = Unescape(parts[4]),
                // a file system mounted read-only as a whole shows it only in its own options, after the dash
                Options = parts[5].Split(',').Concat(parts.Length > dash + 3 && parts[dash + 3].Split(',').Contains("ro") ? new[] { "ro" } : Array.Empty<string>()).Distinct().ToList(),
                FsType = parts[dash + 1],
                Source = Unescape(parts[dash + 2])
            });
        }
        return list;
    }

    private static string Unescape(string s) => Regex.Replace(s, @"\\([0-7]{3})", m => ((char)Convert.ToInt32(m.Groups[1].Value, 8)).ToString());

    // ───── sudoers ─────
    public sealed class SudoParse
    {
        public List<SudoRule> Rules { get; } = new();
        public List<string> SecurePath { get; } = new();
        public List<string> Includes { get; } = new();
        public List<string> IncludeDirs { get; } = new();
        /// <summary>Aliases of every file read so far: sudo has one namespace, and an alias may be defined after it is used.</summary>
        internal Dictionary<string, List<string>> Aliases { get; } = new();
        internal List<SudoSpec> Specs { get; } = new();
        /// <summary>"Defaults !authenticate" switches the password off for every rule.</summary>
        internal bool NoAuthenticate { get; set; }
    }

    internal sealed record SudoSpec(string File, int Line, string Text, List<string> Who, string RunAs, List<(string cmd, bool noPasswd)> Commands);

    private static readonly Regex SudoTag = new(@"^(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT)\s*:\s*", RegexOptions.Compiled);

    public static void ParseSudoers(string file, string text, SudoParse into, Func<string, List<string>> resolveWho)
    {
        var lines = text.Replace("\r", "").Split('\n');
        var logical = new List<(int line, string text)>();
        var sb = new StringBuilder();
        var start = 0;
        for (var i = 0; i < lines.Length; i++)
        {
            var l = lines[i];
            if (sb.Length == 0) start = i + 1;
            if (l.EndsWith('\\') && i + 1 < lines.Length) { sb.Append(l[..^1]).Append(' '); continue; }
            sb.Append(l);
            logical.Add((start, sb.ToString()));
            sb.Clear();
        }
        foreach (var (no, raw) in logical)
        {
            var t = raw.Trim();
            var inc = Regex.Match(t, @"^[#@]include(dir)?\s+(.+)$");
            if (inc.Success) { (inc.Groups[1].Success ? into.IncludeDirs : into.Includes).Add(inc.Groups[2].Value.Trim().Trim('"').Replace("\\ ", " ")); continue; }
            var hash = t.IndexOf('#');
            if (hash >= 0 && !(hash + 1 < t.Length && char.IsDigit(t[hash + 1]))) t = t[..hash].Trim();
            if (t.Length == 0) continue;
            if (t.StartsWith("Defaults"))
            {
                var m = Regex.Match(t, @"secure_path\s*=\s*""?([^""]+)""?");
                if (m.Success) { into.SecurePath.Clear(); into.SecurePath.AddRange(m.Groups[1].Value.Split(':', StringSplitOptions.RemoveEmptyEntries)); }
                if (Regex.IsMatch(t, @"^Defaults\s+(?:.*,\s*)?!authenticate\s*(?:,|$)")) into.NoAuthenticate = true;
                continue;
            }
            var am = Regex.Match(t, @"^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias)\s+(.+)$");
            if (am.Success)
            {
                // NAME = list : NAME2 = list. A colon inside a list (a command argument) does not start a new alias.
                foreach (var def in Regex.Split(am.Groups[2].Value, @"(?<!\\):(?=\s*[A-Z][A-Z0-9_]*\s*=)"))
                {
                    var kv = def.Split('=', 2);
                    if (kv.Length == 2) into.Aliases[kv[0].Trim()] = SplitList(kv[1]);
                }
                continue;
            }
            // user spec: who host = (runas) TAGS: cmnd, TAGS: cmnd [: host = ...]
            var eq = t.IndexOf('=');
            if (eq < 0) continue;
            var left = t[..eq].Trim();
            var sp = left.LastIndexOfAny(new[] { ' ', '\t' });
            if (sp < 0) continue;
            var who = SplitList(left[..sp]).Select(w => w.Trim('"').Replace("\\ ", " ")).ToList();   // %domain\ admins
            string? runAs = null;
            var noPasswd = false;
            var cmds = new List<(string, bool)>();
            // a tag or run-as applies to its command and to those after it, until the opposite appears
            foreach (var item in SplitList(t[(eq + 1)..].Split(" : ")[0], parens: true))
            {
                var c = item;
                while (true)
                {
                    var rm = Regex.Match(c, @"^\(([^)]*)\)\s*");
                    if (rm.Success) { runAs ??= rm.Groups[1].Value.Trim(); c = c[rm.Length..]; continue; }
                    var tm = SudoTag.Match(c);
                    if (!tm.Success) break;
                    if (tm.Groups[1].Value == "NOPASSWD") noPasswd = true;
                    if (tm.Groups[1].Value == "PASSWD") noPasswd = false;
                    c = c[tm.Length..];
                }
                if (c.Length > 0) cmds.Add((c, noPasswd));
            }
            into.Specs.Add(new SudoSpec(file, no, raw.Trim(), who, string.IsNullOrEmpty(runAs) ? "root" : runAs, cmds));
        }

        // resolve everything read so far: an alias from this file may complete a rule from an earlier one
        into.Rules.Clear();
        foreach (var s in into.Specs)
        {
            var cmds = s.Commands.SelectMany(c => Expand(into.Aliases, c.cmd).Select(x => (cmd: x, noPasswd: c.noPasswd || into.NoAuthenticate))).ToList();
            foreach (var w in s.Who.SelectMany(w => Expand(into.Aliases, w)))
                // one rule per password requirement, the riskier first, so "needs no password" is said only of what it is true for
                foreach (var g in cmds.GroupBy(c => c.noPasswd).OrderByDescending(g => g.Key))
                    into.Rules.Add(new SudoRule { SourceFile = s.File, Line = s.Line, Who = w, PrincipalIds = resolveWho(w), RunAs = s.RunAs, Commands = g.Select(c => c.cmd).ToList(), NoPasswd = g.Key, Text = s.Text });
        }
    }

    private static IEnumerable<string> Expand(Dictionary<string, List<string>> aliases, string name, int depth = 0) =>
        depth < 16 && aliases.TryGetValue(name, out var l) ? l.SelectMany(x => Expand(aliases, x, depth + 1)) : new[] { name };

    /// <summary>Splits on commas that are not escaped and, with <paramref name="parens"/>, not inside (user1, user2).</summary>
    private static List<string> SplitList(string s, bool parens = false)
    {
        var list = new List<string>(); var sb = new StringBuilder(); var deep = 0;
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '\\' && i + 1 < s.Length) { sb.Append(s[i]).Append(s[++i]); continue; }
            if (parens && s[i] == '(') deep++;
            if (parens && s[i] == ')') deep--;
            if (s[i] == ',' && deep <= 0) { list.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(s[i]);
        }
        list.Add(sb.ToString());
        return list.Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
    }

    /// <summary>rpm -qa format: one "file, tab, package" line per file. "=" repeats the package name for each file; without it rpm refuses.</summary>
    public const string RpmQuery = @"[%{FILENAMES}\t%{=NAME}\n]";

    // ───── authorized_keys ─────
    private static readonly string[] KeyTypes =
    {
        "ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-rsa-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com"
    };

    public sealed record AuthorizedKey(string Type, string Fingerprint, string? Options, string? Comment);

    public static List<AuthorizedKey> ParseAuthorizedKeys(string text)
    {
        var list = new List<AuthorizedKey>();
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            string? options = null;
            var rest = line;
            if (!KeyTypes.Any(k => line.StartsWith(k + " ")))
            {
                // options run until the first unquoted space
                var inQ = false; var i = 0;
                for (; i < line.Length; i++)
                {
                    if (line[i] == '"' && (i == 0 || line[i - 1] != '\\')) inQ = !inQ;
                    else if (line[i] == ' ' && !inQ) break;
                }
                options = line[..i];
                rest = line[i..].TrimStart();
            }
            var parts = rest.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            byte[] blob;
            try { blob = Convert.FromBase64String(parts[1]); } catch { continue; }
            var fp = "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('=');
            list.Add(new AuthorizedKey(parts[0], fp, options, parts.Length > 2 ? parts[2] : null));
        }
        return list;
    }

    // ───── smb.conf ─────
    public static List<ShareInfo> ParseSmbConf(string text)
    {
        var list = new List<ShareInfo>();
        string? section = null;
        Dictionary<string, string>? kv = null;
        void Flush()
        {
            if (section is null || kv is null) return;
            if (section is "global" or "printers" or "print$") return;
            var yes = (string k) => kv.TryGetValue(k, out var v) && v.Trim().ToLowerInvariant() is "yes" or "true" or "1";
            var no = (string k) => kv.TryGetValue(k, out var v) && v.Trim().ToLowerInvariant() is "no" or "false" or "0";
            var writable = yes("writable") || yes("writeable") || yes("write ok") || no("read only");
            list.Add(new ShareInfo
            {
                Protocol = ShareProtocol.Samba, Name = section, LocalPath = kv.GetValueOrDefault("path", section == "homes" ? "/home" : ""),
                GuestOk = yes("guest ok") || yes("public") || yes("guest only"), Writable = writable, Options = new(kv)
            });
        }
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var l = raw.Trim();
            if (l.Length == 0 || l[0] is '#' or ';') continue;
            if (l.StartsWith('[') && l.EndsWith(']')) { Flush(); section = l[1..^1].Trim(); kv = new(StringComparer.OrdinalIgnoreCase); continue; }
            var eq = l.IndexOf('=');
            if (eq > 0 && kv is not null) kv[l[..eq].Trim().ToLowerInvariant()] = l[(eq + 1)..].Trim();
        }
        Flush();
        return list;
    }

    // ───── /etc/exports ─────
    public static List<ShareInfo> ParseExports(string text)
    {
        var list = new List<ShareInfo>();
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var l = raw.Trim();
            if (l.Length == 0 || l.StartsWith('#')) continue;
            var m = Regex.Match(l, @"^(""[^""]+""|\S+)\s*(.*)$");
            var path = m.Groups[1].Value.Trim('"');
            var s = new ShareInfo { Protocol = ShareProtocol.Nfs, Name = path, LocalPath = path };
            foreach (Match c in Regex.Matches(m.Groups[2].Value, @"([^\s(]*)(?:\(([^)]*)\))?"))
            {
                if (c.Length == 0) continue;
                var host = c.Groups[1].Value.Length == 0 ? "*" : c.Groups[1].Value;
                var opts = c.Groups[2].Value.Split(',', StringSplitOptions.RemoveEmptyEntries).ToList();
                s.Clients.Add(c.Groups[2].Success ? $"{host}({string.Join(",", opts)})" : host);
                var any = host is "*" or "0.0.0.0/0" or "::/0";
                if (any && opts.Contains("rw")) s.ReadWriteToAny = true;
                if (opts.Contains("no_root_squash")) s.NoRootSquash = true;
                if (opts.Contains("rw")) s.Writable = true;
            }
            list.Add(s);
        }
        return list;
    }

    // ───── auditd ─────
    /// <summary>
    /// What the kernel audits now, when it could be asked; the rule files only otherwise. A rule in a file that is not
    /// loaded (removed since the last start, or never loaded) records nothing, so it must not make a folder look audited.
    /// </summary>
    public static string AuditRulesInForce(string? live, string files) => live ?? files;

    public static List<AuditWatch> ParseAuditRules(string text)
    {
        var list = new List<AuditWatch>();
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var l = raw.Trim();
            if (l.Length == 0 || l.StartsWith('#')) continue;
            if (Regex.IsMatch(l, @"^-a\s+(never,|\w+,never\b)")) continue;   // "never" rules switch auditing off for a path
            var w = Regex.Match(l, @"-w\s+(\S+)");
            if (w.Success)
            {
                var p = Regex.Match(l, @"-p\s+([rwxa]+)");
                var k = Regex.Match(l, @"-k\s+(\S+)");
                list.Add(new AuditWatch { Path = w.Groups[1].Value.TrimEnd('/') is { Length: > 0 } x ? x : "/", Perms = p.Success ? p.Groups[1].Value : "rwxa", Key = k.Success ? k.Groups[1].Value : null });
                continue;
            }
            var dir = Regex.Match(l, @"-F\s+(?:dir|path)=(\S+)");
            var perm = Regex.Match(l, @"-F\s+perm=([rwxa]+)");
            if (dir.Success && l.Contains("-a"))
            {
                var k = Regex.Match(l, @"(?:-k\s+|-F\s+key=)(\S+)");
                list.Add(new AuditWatch { Path = dir.Groups[1].Value.TrimEnd('/'), Perms = perm.Success ? perm.Groups[1].Value : "rwxa", Key = k.Success ? k.Groups[1].Value : null });
            }
        }
        return list;
    }

    public static long AuditCapacity(string auditdConf)
    {
        long maxMb = 8, num = 5;
        foreach (var raw in auditdConf.Split('\n'))
        {
            var l = raw.Trim();
            var m = Regex.Match(l, @"^max_log_file\s*=\s*(\d+)");
            if (m.Success) maxMb = long.Parse(m.Groups[1].Value);
            m = Regex.Match(l, @"^num_logs\s*=\s*(\d+)");
            if (m.Success) num = Math.Max(1, long.Parse(m.Groups[1].Value));
        }
        return maxMb * num * 1024 * 1024;
    }

    /// <summary>Storage= from journald.conf; null when not set (auto).</summary>
    public static string? JournalStorage(string conf)
    {
        string? v = null;
        foreach (var raw in conf.Split('\n'))
        {
            var m = Regex.Match(raw.Trim(), @"^Storage\s*=\s*(\w+)");
            if (m.Success) v = m.Groups[1].Value.ToLowerInvariant();
        }
        return v;
    }

    // ───── /etc/shadow ─────
    public sealed record ShadowEntry(string Name, bool Locked, bool Expired, bool NoPassword);

    public static Dictionary<string, ShadowEntry> ParseShadow(string text, long todayDays)
    {
        var d = new Dictionary<string, ShadowEntry>();
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var f = line.Split(':');
            if (f.Length < 2) continue;
            var pw = f[1];
            // "!" / "!!" / "*" alone: no password was ever set (key-only or service account).
            // "!<hash>": a real password that an administrator locked (usermod -L / passwd -l).
            var body = pw.TrimStart('!');
            var locked = pw.StartsWith('!') && body.Length > 1 && body != "*";
            var expired = f.Length > 7 && long.TryParse(f[7], out var exp) && exp > 0 && exp <= todayDays;
            d[f[0]] = new ShadowEntry(f[0], locked, expired, pw.Length == 0 || pw is "!" or "!!" or "*" or "!*");
        }
        return d;
    }

    // ───── PATH assignments in shell profiles ─────
    public static List<string> PathAssignments(string text)
    {
        var dirs = new List<string>();
        foreach (Match m in Regex.Matches(text, @"(?m)^\s*(?:export\s+)?PATH=[""']?([^""'\n]+)[""']?"))
            foreach (var p in m.Groups[1].Value.Split(':'))
            {
                var x = p.Trim();
                if (x.Length == 0 || x.Contains('$')) continue;
                dirs.Add(x.TrimEnd('/'));
            }
        return dirs;
    }

    /// <summary>Decodes a Linux name. Invalid UTF-8 becomes \xNN escapes and <paramref name="valid"/> is false.</summary>
    public static string DecodeName(byte[] b, out bool valid)
    {
        try { valid = true; return new UTF8Encoding(false, true).GetString(b); }
        catch (DecoderFallbackException)
        {
            valid = false;
            var sb = new StringBuilder();
            var i = 0;
            var strict = new UTF8Encoding(false, true);
            while (i < b.Length)
            {
                var len = b[i] < 0x80 ? 1 : b[i] >= 0xF0 ? 4 : b[i] >= 0xE0 ? 3 : b[i] >= 0xC0 ? 2 : 0;
                if (len > 0 && i + len <= b.Length)
                {
                    try { sb.Append(strict.GetString(b, i, len)); i += len; continue; } catch (DecoderFallbackException) { }
                }
                sb.Append($"\\x{b[i]:x2}");
                i++;
            }
            return sb.ToString();
        }
    }
}
