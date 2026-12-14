using System.Runtime.InteropServices;
using Vera.Core;
using Vera.Engine;

namespace Vera.Setup;

/// <summary>What setup can see about this computer, so every field starts with a sensible value.</summary>
public sealed class Environment2
{
    public string Host { get; init; } = Environment.MachineName;
    public string Platform { get; init; } = OperatingSystem.IsWindows() ? "Windows" : "Linux";
    public string Os { get; init; } = RuntimeInformation.OSDescription;
    public string User { get; init; } = Environment.UserDomainName is { Length: > 0 } d && OperatingSystem.IsWindows() ? $@"{d}\{Environment.UserName}" : Environment.UserName;
    public bool Elevated { get; init; } = SetupPaths.Elevated;
    public string Scope { get; init; } = SetupPaths.Scope;
    public string ConfigDir { get; init; } = SetupPaths.ConfigDirFor(SetupPaths.Scope);
    public string? ExistingSettings { get; init; }
    public string TimeZone { get; init; } = TimeZoneInfo.Local.Id;
    public string Version { get; init; } = typeof(Environment2).Assembly.GetName().Version?.ToString(3) ?? "0";
    public string? VeraExe { get; init; } = SetupPaths.VeraExecutable();
    public bool HasSsh { get; init; }
    public bool HasSystemd { get; init; }
    public bool HasAuditd { get; init; }
    public List<Suggestion> Roots { get; init; } = new();
    public List<string> LocalGroups { get; init; } = new();
    public List<string> BuiltInPrivileged { get; init; } = new();
    public List<string> SecretsStored { get; init; } = new();
    public StorageSettings DefaultStorage { get; init; } = new();
    public string DefaultKey { get; init; } = "";
    public PolicyDefaults Policy { get; init; } = new();

    public sealed record Suggestion(string Path, string Note, bool Recommended = false);
    public sealed record PolicyDefaults(int DormantDays = 90, int ReviewMaxAgeDays = 180, int PrivilegedThreshold = 5);

    public static Environment2 Detect(string? existingSettings = null)
    {
        var scope = SetupPaths.Scope;
        var defaults = new RulesConfig();
        var win = OperatingSystem.IsWindows();
        var cfgDir = existingSettings is null ? SetupPaths.ConfigDirFor(scope) : Path.GetDirectoryName(Path.GetFullPath(existingSettings))!;
        var store = new SecretStore(cfgDir, cfgDir.StartsWith(SetupPaths.MachineDir, StringComparison.OrdinalIgnoreCase));
        return new Environment2
        {
            ConfigDir = cfgDir,
            ExistingSettings = existingSettings,
            HasSsh = OnPath(win ? "ssh.exe" : "ssh"),
            HasSystemd = !win && Directory.Exists("/run/systemd/system"),
            HasAuditd = !win && (File.Exists("/sbin/auditctl") || File.Exists("/usr/sbin/auditctl")),
            Roots = win ? WindowsRoots() : LinuxRoots(),
            LocalGroups = win ? new() : LinuxGroups(),
            BuiltInPrivileged = win
                ? defaults.PrivilegedGroups.Windows.Select(s => WellKnown.Name(s) ?? s).ToList()
                : defaults.PrivilegedGroups.Linux,
            SecretsStored = store.Names.ToList(),
            DefaultStorage = SetupPaths.DefaultStorage(scope),
            DefaultKey = SetupPaths.DefaultKey(scope),
            Policy = new PolicyDefaults(defaults.DormantDays, defaults.ReviewMaxAgeDays, defaults.PrivilegedThreshold)
        };
    }

    private static List<Suggestion> WindowsRoots()
    {
        var list = new List<Suggestion>();
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                list.Add(new Suggestion(d.RootDirectory.FullName, $"{d.VolumeLabel} {Gb(d.TotalSize - d.TotalFreeSpace)} used".Trim(), d.Name.StartsWith("C", StringComparison.OrdinalIgnoreCase)));
            }
            catch (IOException) { }
        }
        foreach (var p in new[] { @"C:\Shares", @"D:\Shares", @"C:\Data", @"D:\Data", @"C:\inetpub" })
            if (Directory.Exists(p)) list.Add(new Suggestion(p, "data folder"));
        return list;
    }

    private static List<Suggestion> LinuxRoots()
    {
        var list = new List<Suggestion> { new("/", "the whole system: recommended, also finds hidden and privileged files", true) };
        foreach (var (p, note) in new[] { ("/srv", "served data"), ("/home", "home folders"), ("/opt", "installed software"), ("/var/www", "web content"), ("/data", "data volume"), ("/etc", "configuration") })
            if (Directory.Exists(p)) list.Add(new Suggestion(p, note));
        return list;
    }

    private static List<string> LinuxGroups()
    {
        try
        {
            return File.ReadLines("/etc/group").Select(l => l.Split(':')).Where(f => f.Length > 2 && int.TryParse(f[2], out var gid) && (gid >= 1000 || f[0] is "sudo" or "wheel" or "adm" or "docker" or "lxd" or "disk"))
                .Select(f => f[0]).Where(g => g != "nogroup").OrderBy(g => g).ToList();
        }
        catch (IOException) { return new(); }
    }

    private static bool OnPath(string exe) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries).Any(d => File.Exists(Path.Combine(d, exe)));

    private static string Gb(long b) => $"{b / 1_000_000_000.0:N0} GB";
}

/// <summary>What a path check finds: used by the wizard as each folder is typed.</summary>
public sealed record PathCheck(bool Absolute, bool Exists, bool IsDirectory, bool Writable, long? FreeBytes, string Message)
{
    public static PathCheck Of(string path, bool wantDirectory)
    {
        if (string.IsNullOrWhiteSpace(path)) return new(false, false, false, false, null, "Enter a path");
        if (!Path.IsPathFullyQualified(path)) return new(false, false, false, false, null, OperatingSystem.IsWindows() ? @"Use a full path, such as D:\VERA" : "Use a full path starting with /");
        var exists = wantDirectory ? Directory.Exists(path) : File.Exists(path);
        var isDir = Directory.Exists(path);
        // the nearest folder that exists decides whether it can be created and how much room there is
        var probe = wantDirectory ? path : Path.GetDirectoryName(path)!;
        while (probe is not null && !Directory.Exists(probe)) probe = Path.GetDirectoryName(probe);
        var writable = probe is not null && CanWrite(probe);
        long? free = null;
        try { if (probe is not null) free = new DriveInfo(Path.GetPathRoot(probe)!).AvailableFreeSpace; } catch (Exception) { }
        if (!OperatingSystem.IsWindows() && probe is not null)
            try { free = new DriveInfo(probe).AvailableFreeSpace; } catch (Exception) { }
        var msg = !exists && !writable ? "Cannot be created with your current rights"
            : !writable ? "Exists, but you cannot write to it"
            : exists ? $"Exists{(free is { } f ? $" · {f / 1_000_000_000.0:N1} GB free" : "")}"
            : $"Will be created{(free is { } g ? $" · {g / 1_000_000_000.0:N1} GB free" : "")}";
        return new(true, exists, isDir, writable, free, msg);
    }

    private static bool CanWrite(string dir)
    {
        try
        {
            var f = Path.Combine(dir, $".vera-probe-{Guid.NewGuid():N}");
            File.WriteAllText(f, "");
            File.Delete(f);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { return false; }
    }
}
