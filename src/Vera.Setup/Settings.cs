using System.Text.Json;
using System.Text.Json.Serialization;
using Vera.Ai;
using Vera.Core;
using Vera.Engine;
using Vera.Integrations;

namespace Vera.Setup;

/// <summary>
/// Everything the setup wizard collects, in one file. The CLI, the scheduled run and the desktop app all read it;
/// a command-line option always wins over a setting. Secrets are not in this file: it names entries in the secret store.
/// </summary>
public sealed class VeraSettings
{
    public int SchemaVersion { get; set; } = 1;
    public DateTimeOffset? SavedOn { get; set; }
    public string? SavedBy { get; set; }

    /// <summary>local: scan this computer. workstation: also collect from other servers over SSH.</summary>
    public string Mode { get; set; } = "local";
    public OrganizationSettings Organization { get; set; } = new();
    public StorageSettings Storage { get; set; } = new();
    public ScopeSettings Scope { get; set; } = new();
    public List<ClassifiedPath> Classification { get; set; } = new();
    public PolicySettings Policy { get; set; } = new();
    public AiOptions Ai { get; set; } = new();
    public NetworkOptions Network { get; set; } = new();
    public List<IntegrationOptions> Integrations { get; set; } = new();
    public ReportSettings Reports { get; set; } = new();
    public ScheduleSettings Schedule { get; set; } = new();

    public static readonly JsonSerializerOptions Options = new(Json.Pretty) { DefaultIgnoreCondition = JsonIgnoreCondition.Never };

    public string ToJson() => JsonSerializer.Serialize(this, Options);
    public static VeraSettings FromJson(string json) =>
        JsonSerializer.Deserialize<VeraSettings>(json, Options) ?? throw new InvalidDataException("The settings file is empty");

    public static VeraSettings Load(string path) => FromJson(File.ReadAllText(path));

    /// <summary>The settings in effect: --settings, then VERA_SETTINGS, then the user's file, then the machine's (the machine's first when elevated). Null when none exists.</summary>
    public static (VeraSettings settings, string path)? Find(string? explicitPath = null)
    {
        var p = SetupPaths.Locate(explicitPath);
        return p is null ? null : (Load(p), p);
    }

    /// <summary>Like <see cref="Find"/>, but a broken file is reported instead of thrown, so a bad edit never stops a scan.</summary>
    public static VeraSettings? TryFind(string? explicitPath, Action<string>? warn = null)
    {
        try { return Find(explicitPath)?.settings; }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or IOException or UnauthorizedAccessException)
        {
            warn?.Invoke($"Settings not used ({ex.Message}). Run vera setup to fix them.");
            return null;
        }
    }

    public string OrganisationForReports => Reports.Organisation is { Length: > 0 } o ? o : Organization.Name;

    /// <summary>The data owner of the nearest classified folder at or above <paramref name="path"/>.</summary>
    public string? OwnerOf(string hostName, string path, Platform platform)
    {
        var cmp = platform == Platform.Windows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return Classification
            .Where(c => c.Owner is { Length: > 0 } && (c.Host.Length == 0 || c.Host.Equals(hostName, StringComparison.OrdinalIgnoreCase)))
            .Where(c => path.Equals(c.Path, cmp) || path.StartsWith(c.Path.TrimEnd('/', '\\') + (platform == Platform.Windows ? "\\" : "/"), cmp))
            .OrderByDescending(c => c.Path.Length).FirstOrDefault()?.Owner;
    }
}

public sealed class OrganizationSettings
{
    public string Name { get; set; } = "";
    public string Department { get; set; } = "";
    public string PreparedBy { get; set; } = "";
    public string Email { get; set; } = "";
    public string TimeZone { get; set; } = TimeZoneInfo.Local.Id;
}

public sealed class StorageSettings
{
    public string Database { get; set; } = "";
    public string Evidence { get; set; } = "";
    public string Bundles { get; set; } = "";
}

public sealed class ScopeSettings
{
    /// <summary>Folders scanned on this computer. Empty means the whole system (C:\ or /).</summary>
    public List<string> Roots { get; set; } = new();
    public List<string> Exclude { get; set; } = new();
    /// <summary>Extra paths outside the roots (Linux: /dev/shm is added by default for a whole-system scan).</summary>
    public List<string> Include { get; set; } = new();
    public int? Depth { get; set; }
    public bool Timeline { get; set; } = true;
    public List<RemoteHost> Remote { get; set; } = new();
}

public sealed class RemoteHost
{
    public string Name { get; set; } = "";
    /// <summary>user@server, as for ssh. Authentication uses the operator's own SSH keys.</summary>
    public string Address { get; set; } = "";
    public bool Sudo { get; set; } = true;
    public List<string> Roots { get; set; } = new();
}

public sealed class ClassifiedPath
{
    /// <summary>Host name; empty means this computer.</summary>
    public string Host { get; set; } = "";
    public string Path { get; set; } = "";
    public Classification Level { get; set; } = Classification.Internal;
    /// <summary>The person or team accountable for the data. Shown in tickets and notifications.</summary>
    public string? Owner { get; set; }
}

/// <summary>Policy choices layered over config/rules.json. Empty or null means keep the file's value.</summary>
public sealed class PolicySettings
{
    /// <summary>Groups whose members count as administrators, in addition to the built-in ones. Names or SIDs.</summary>
    public List<string> ExtraPrivilegedGroups { get; set; } = new();
    /// <summary>Accounts that legitimately run without a person (password-less sudo is expected for them).</summary>
    public List<string> ServiceAccounts { get; set; } = new();
    public int? DormantDays { get; set; }
    public int? ReviewMaxAgeDays { get; set; }
    public int? PrivilegedThreshold { get; set; }
    /// <summary>Folders where a break in inherited permissions is intended.</summary>
    public List<string> Boundaries { get; set; } = new();

    public RulesConfig ApplyTo(RulesConfig c)
    {
        foreach (var g in ExtraPrivilegedGroups.Where(g => g.Length > 0))
        {
            if (!c.PrivilegedGroups.Windows.Contains(g, StringComparer.OrdinalIgnoreCase)) c.PrivilegedGroups.Windows.Add(g);
            if (!c.PrivilegedGroups.Linux.Contains(g)) c.PrivilegedGroups.Linux.Add(g);
        }
        foreach (var s in ServiceAccounts.Where(s => s.Length > 0 && !c.ServiceAccounts.Contains(s))) c.ServiceAccounts.Add(s);
        foreach (var b in Boundaries.Where(b => b.Length > 0 && !c.Boundaries.Contains(b))) c.Boundaries.Add(b);
        if (DormantDays is { } d) c.DormantDays = d;
        if (ReviewMaxAgeDays is { } r) c.ReviewMaxAgeDays = r;
        if (PrivilegedThreshold is { } t) c.PrivilegedThreshold = t;
        return c;
    }
}

public sealed class ReportSettings
{
    /// <summary>Name printed on reports. Empty means the organisation name.</summary>
    public string Organisation { get; set; } = "";
    public bool Sign { get; set; } = true;
    /// <summary>Private key used to sign bundles and evidence packs. Setup creates one when empty.</summary>
    public string SigningKey { get; set; } = "";
}

public sealed class ScheduleSettings
{
    public bool Enabled { get; set; }
    /// <summary>daily, weekly or monthly.</summary>
    public string Frequency { get; set; } = "weekly";
    public DayOfWeek Day { get; set; } = DayOfWeek.Monday;
    public int DayOfMonth { get; set; } = 1;
    /// <summary>Local time, HH:mm.</summary>
    public string Time { get; set; } = "02:00";
    /// <summary>Write a signed evidence pack after each scheduled run.</summary>
    public bool EvidencePack { get; set; }
}

/// <summary>Where settings, data and secrets live. Machine-wide when elevated, per-user otherwise.</summary>
public static class SetupPaths
{
    public static bool Elevated => Environment.IsPrivilegedProcess;
    public const string FileName = "settings.json";

    public static string MachineDir => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VERA")
        : "/etc/vera";

    /// <summary>VERA was set up for the whole computer, and this process may not read that setup (it needs administrator or root).</summary>
    public static bool MachineSetupLocked()
    {
        if (Elevated || !Directory.Exists(MachineDir)) return false;
        try { Directory.EnumerateFileSystemEntries(MachineDir).Any(); return false; }
        catch (UnauthorizedAccessException) { return true; }
    }

    public static string UserDir => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VERA")
        : Path.Combine(Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } x ? x : Path.Combine(Home, ".config"), "vera");

    public static string MachineDataDir => OperatingSystem.IsWindows() ? MachineDir : "/var/lib/vera";

    public static string UserDataDir => OperatingSystem.IsWindows()
        ? UserDir
        : Path.Combine(Environment.GetEnvironmentVariable("XDG_DATA_HOME") is { Length: > 0 } x ? x : Path.Combine(Home, ".local", "share"), "vera");

    private static string Home => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

    /// <summary>The scope a new setup writes to.</summary>
    public static string Scope => Elevated ? "machine" : "user";
    public static string ConfigDirFor(string scope) => scope == "machine" ? MachineDir : UserDir;
    public static string DataDirFor(string scope) => scope == "machine" ? MachineDataDir : UserDataDir;

    public static string? Locate(string? explicitPath = null)
    {
        if (explicitPath is "none") return null;
        if (explicitPath is { Length: > 0 }) return File.Exists(explicitPath) ? explicitPath : throw new FileNotFoundException($"No settings file at {explicitPath}");
        if (Environment.GetEnvironmentVariable("VERA_SETTINGS") is { Length: > 0 } env)
            return env.Equals("none", StringComparison.OrdinalIgnoreCase) ? null : File.Exists(env) ? env : throw new FileNotFoundException($"VERA_SETTINGS points to {env}, which does not exist");
        // an administrator works on the machine-wide setup; a file left from trying VERA as a normal user must not shadow it
        foreach (var d in Elevated ? new[] { MachineDir, UserDir } : new[] { UserDir, MachineDir })
        {
            var f = Path.Combine(d, FileName);
            if (File.Exists(f)) return f;
        }
        return null;
    }

    /// <summary>Defaults for a new setup in the given scope.</summary>
    public static StorageSettings DefaultStorage(string scope)
    {
        var d = DataDirFor(scope);
        return new StorageSettings { Database = Path.Combine(d, "vera.db"), Evidence = Path.Combine(d, "evidence"), Bundles = Path.Combine(d, "bundles") };
    }

    public static string DefaultKey(string scope) => Path.Combine(ConfigDirFor(scope), "keys", "signing.pem");

    /// <summary>The vera command-line program: this process if it is vera, otherwise the one beside it.</summary>
    public static string? VeraExecutable()
    {
        var exe = OperatingSystem.IsWindows() ? "vera.exe" : "vera";
        if (Environment.ProcessPath is { } p && Path.GetFileName(p).Equals(exe, StringComparison.OrdinalIgnoreCase)) return p;
        foreach (var dir in new[] { AppContext.BaseDirectory, Path.Combine(AppContext.BaseDirectory, "cli") })
            if (File.Exists(Path.Combine(dir, exe))) return Path.GetFullPath(Path.Combine(dir, exe));
        return null;
    }
}
