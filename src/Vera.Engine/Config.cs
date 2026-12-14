using System.Text.Json;
using System.Text.RegularExpressions;
using Vera.Core;

namespace Vera.Engine;

/// <summary>Thresholds and lists from config/rules.json. Defaults match the plan; the file overrides them.</summary>
public sealed class RulesConfig
{
    public PerPlatform<List<string>> BroadGroups { get; set; } = new()
    {
        Windows = new() { WellKnown.Everyone, WellKnown.AuthenticatedUsers, WellKnown.Users, WellKnown.Guests, "*-513" },
        Linux = new() { "users" }
    };
    public PerPlatform<List<string>> PrivilegedGroups { get; set; } = new()
    {
        Windows = new() { WellKnown.Administrators, WellKnown.BackupOperators },
        Linux = new() { "sudo", "wheel", "admin" }
    };
    public int PrivilegedThreshold { get; set; } = 5;
    public int DormantDays { get; set; } = 90;
    public int ReviewMaxAgeDays { get; set; } = 180;
    public PerPlatform<List<string>> AllowedOwners { get; set; } = new()
    {
        Windows = new() { WellKnown.Administrators, WellKnown.System, WellKnown.TrustedInstaller },
        Linux = new() { "root" }
    };
    /// <summary>Folders where an inheritance break is intended (R10).</summary>
    public List<string> Boundaries { get; set; } = new();
    public List<string> ShellPrograms { get; set; } = new()
    {
        "vi", "vim", "nvim", "view", "nano", "pico", "ed", "emacs", "less", "more", "man", "most", "find", "awk", "gawk", "mawk",
        "sed", "perl", "python", "python2", "python3", "ruby", "lua", "php", "node", "bash", "sh", "dash", "zsh", "ksh", "csh",
        "tcsh", "fish", "env", "tar", "zip", "git", "ftp", "nmap", "rsync", "scp", "ssh", "script", "socat", "nc", "tee", "cp",
        "dd", "docker", "journalctl", "systemctl", "crontab", "watch", "xargs", "busybox", "expect", "gdb", "strace", "taskset", "nice", "timeout"
    };
    public List<string> DangerousCapabilities { get; set; } = new()
    {
        "cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search", "cap_sys_admin", "cap_sys_ptrace", "cap_chown", "cap_fowner"
    };
    public List<string> ServiceAccounts { get; set; } = new();
    public long AuditLogMinBytes { get; set; } = 192L * 1024 * 1024;
    public long LargeHiddenBytes { get; set; } = 100L * 1024 * 1024;
    public PerPlatform<List<string>> SystemPaths { get; set; } = new()
    {
        Windows = new() { @"C:\Program Files", @"C:\Program Files (x86)", @"C:\Windows", @"C:\Windows\System32" },
        Linux = new() { "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local/bin", "/usr/local/sbin" }
    };
    public PerPlatform<List<string>> TempPaths { get; set; } = new()
    {
        Windows = new() { @"C:\Windows\Temp", @"C:\ProgramData", @"C:\Users\Public", @"C:\Temp" },
        Linux = new() { "/tmp", "/var/tmp", "/dev/shm" }
    };
    public List<string> SetuidSystemPrefixes { get; set; } = new() { "/usr/", "/bin/", "/sbin/", "/lib/" };

    public static RulesConfig Load(string? path)
    {
        if (path is null || !File.Exists(path)) return new RulesConfig();
        return JsonSerializer.Deserialize<RulesConfig>(File.ReadAllText(path), Json.Pretty) ?? new RulesConfig();
    }
}

public sealed class PerPlatform<T> where T : new()
{
    public T Windows { get; set; } = new();
    public T Linux { get; set; } = new();
    public T For(Platform p) => p == Platform.Windows ? Windows : Linux;
}

/// <summary>Stock entries that are not findings. One file per platform.</summary>
public sealed class Baseline
{
    public List<BaselineEntry> Entries { get; set; } = new();

    public bool Covers(string ruleId, Platform platform, string path, string? principal = null) =>
        Entries.Any(e => e.AppliesTo(ruleId) &&
                         (e.Platform is null || e.Platform == platform) &&
                         e.Matches(path, platform) &&
                         (e.Principal is null || principal is null || string.Equals(e.Principal, principal, StringComparison.OrdinalIgnoreCase)));

    public static Baseline Load(params string?[] files)
    {
        var b = new Baseline();
        foreach (var f in files)
            if (f is not null && File.Exists(f))
                b.Entries.AddRange(JsonSerializer.Deserialize<Baseline>(File.ReadAllText(f), Json.Pretty)?.Entries ?? new());
        return b;
    }
}

public sealed class BaselineEntry
{
    public string Rule { get; set; } = "*";
    public Platform? Platform { get; set; }
    /// <summary>Glob: * matches within one path segment, ** across segments.</summary>
    public string Path { get; set; } = "";
    public string? Principal { get; set; }
    public string Reason { get; set; } = "";
    private Regex? _rx;
    private HashSet<string>? _rules;
    public bool AppliesTo(string ruleId) => Rule == "*" || (_rules ??= Rule.Split(',', StringSplitOptions.TrimEntries).ToHashSet()).Contains(ruleId);

    public bool Matches(string path, Platform platform)
    {
        _rx ??= Glob.ToRegex(Path, platform);
        return _rx.IsMatch(path);
    }
}

public static class Glob
{
    public static Regex ToRegex(string glob, Platform platform)
    {
        var sep = platform == Platform.Windows ? @"\\" : "/";
        var notSep = platform == Platform.Windows ? @"[^\\]" : "[^/]";
        var rx = "^" + Regex.Escape(glob).Replace(@"\*\*", "\u0001").Replace(@"\*", notSep + "*").Replace("\u0001", ".*").Replace(@"\?", notSep) + "$";
        _ = sep;
        return new Regex(rx, RegexOptions.Compiled | (platform == Platform.Windows ? RegexOptions.IgnoreCase : RegexOptions.None));
    }
}

/// <summary>Resolves a path's classification from the nearest tagged ancestor-or-self.</summary>
public sealed class ClassificationResolver
{
    private readonly Dictionary<string, Classification> _tags;
    private readonly Platform _platform;

    public ClassificationResolver(IEnumerable<ClassificationTag> tags, string hostId, Platform platform)
    {
        _platform = platform;
        var cmp = platform == Platform.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        _tags = tags.Where(t => t.HostId == hostId).GroupBy(t => t.Path, cmp)
                    .ToDictionary(g => g.Key, g => g.OrderByDescending(t => t.SetOn).First().Level, cmp);
    }

    // Folder → classification, filled as paths are asked about. Rules ask for every object in the scan, and siblings
    // share the answer, so each folder's chain of parents is walked once.
    private readonly Dictionary<string, Classification> _memo = new();

    public Classification Of(string path)
    {
        if (_tags.Count == 0) return Classification.Unclassified;
        if (_tags.TryGetValue(path, out var c)) return c;
        var parent = PathUtil.Parent(path);
        if (parent is null) return Classification.Unclassified;
        lock (_memo)
            if (_memo.TryGetValue(parent, out c)) return c;
        c = Of(parent);
        lock (_memo) _memo[parent] = c;
        return c;
    }

    public bool IsExplicit(string path) => _tags.ContainsKey(path);
    public IReadOnlyDictionary<string, Classification> Tags => _tags;
    public Classification Highest => _tags.Count == 0 ? Classification.Unclassified : _tags.Values.Max();
    public bool IsSensitive(string path) => Of(path) is Classification.Confidential or Classification.Restricted;
}

public static class Scoring
{
    public static int Impact(Classification c) => c == Classification.Unclassified ? 2 : (int)c;

    public static Rating RatingOf(int score) => score switch
    {
        <= 4 => Rating.Low,
        <= 9 => Rating.Medium,
        <= 16 => Rating.High,
        _ => Rating.Critical
    };

    public static (int impact, int likelihood, int score, Rating rating) Score(Classification c, int baseLikelihood, bool networkExposed)
    {
        var i = Impact(c);
        var l = Math.Min(5, baseLikelihood + (networkExposed ? 1 : 0));
        var s = i * l;
        return (i, l, s, RatingOf(s));
    }
}
