using System.Diagnostics;
using System.Text;
using Vera.Bundle;
using Vera.Core;
using Vera.Data;

namespace Vera.Setup;

public sealed record PlannedAction(string Id, string Title, string Detail);
public sealed record ActionResult(string Id, string Title, bool Ok, string Message, string? Command = null);

/// <summary>
/// Turns wizard answers into changes on disk. <see cref="Plan"/> lists them without touching anything;
/// <see cref="Run"/> does them in order and reports each one. A failed step does not undo the earlier ones,
/// and running setup again is always safe.
/// </summary>
public sealed class SetupApplier(VeraSettings s, IReadOnlyDictionary<string, string> newSecrets, string scope)
{
    public string ConfigDir { get; } = SetupPaths.ConfigDirFor(scope);
    public string SettingsPath => Path.Combine(ConfigDir, SetupPaths.FileName);
    private bool Machine => scope == "machine";

    public List<PlannedAction> Plan()
    {
        var p = new List<PlannedAction>
        {
            new("folders", "Create folders", string.Join(" · ", Folders()))
        };
        var secrets = newSecrets.Where(kv => kv.Value.Length > 0).Select(kv => kv.Key).ToList();
        if (secrets.Count > 0) p.Add(new("secrets", "Store secrets securely", $"{secrets.Count} value(s) in {Path.Combine(ConfigDir, SecretStore.FileName)}, {(OperatingSystem.IsWindows() ? "encrypted with Windows DPAPI" : "readable only by " + Environment.UserName)}"));
        if (s.Reports.Sign)
        {
            var key = KeyPath();
            p.Add(File.Exists(key) ? new("key", "Use the signing key", key) : new("key", "Create a signing key", $"{key} and {Path.ChangeExtension(key, ".pub.pem")}"));
        }
        p.Add(new("settings", File.Exists(SettingsPath) ? "Update the settings file" : "Write the settings file", SettingsPath + (File.Exists(SettingsPath) ? " (the current one is kept as a .bak copy)" : "")));
        if (s.Classification.Count > 0) p.Add(new("classification", "Record data classification", $"{s.Classification.Count} folder(s); applied to the database now if this host was scanned, otherwise at its first scan"));
        if (s.Schedule.Enabled) p.Add(new("schedule", "Install the scheduled scan", Schedule.Describe(s.Schedule)));
        else p.Add(new("schedule", "Remove any scheduled scan", "Scheduling is off"));
        return p;
    }

    public List<ActionResult> Run()
    {
        var r = new List<ActionResult>();
        void Do(string id, string title, Func<(string msg, string? cmd)> act)
        {
            try { var (m, c) = act(); r.Add(new ActionResult(id, title, true, m, c)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception or SqliteException)
            { r.Add(new ActionResult(id, title, false, ex.Message)); }
        }

        Do("folders", "Create folders", () =>
        {
            foreach (var d in Folders()) Directory.CreateDirectory(d);
            if (Machine && OperatingSystem.IsWindows()) SecretStore.RestrictFolder(SetupPaths.MachineDir);
            return ($"{Folders().Count} folder(s) ready", null);
        });

        var existing = new SecretStore(ConfigDir, Machine);
        var used = Referenced().ToHashSet();
        if (newSecrets.Any(kv => kv.Value.Length > 0) || existing.Names.Any(n => !used.Contains(n)))
            Do("secrets", "Store secrets securely", () =>
            {
                var store = new SecretStore(ConfigDir, Machine);
                foreach (var (k, v) in newSecrets.Where(kv => kv.Value.Length > 0)) store.Set(k, v);
                // drop secrets no longer referenced, so a removed integration leaves nothing behind
                var removed = store.Names.Count(n => !used.Contains(n));
                foreach (var stale in store.Names.Where(n => !used.Contains(n)).ToList()) store.Remove(stale);
                store.Save();
                var added = newSecrets.Count(kv => kv.Value.Length > 0);
                return (string.Join("; ", new[] { added > 0 ? $"{added} secret(s) stored" : null, removed > 0 ? $"{removed} no longer used, removed" : null }.Where(x => x is not null)), null);
            });

        if (s.Reports.Sign)
            Do("key", "Signing key", () =>
            {
                var key = KeyPath();
                s.Reports.SigningKey = key;
                if (File.Exists(key)) return ("Existing key kept", null);
                Directory.CreateDirectory(Path.GetDirectoryName(key)!);
                using var k = ScanBundle.NewKey();
                SecretStore.WriteRestricted(key, k.ExportPkcs8PrivateKeyPem(), Machine);
                File.WriteAllText(Path.ChangeExtension(key, ".pub.pem"), k.ExportSubjectPublicKeyInfoPem());
                return ($"Created. Give {Path.GetFileName(Path.ChangeExtension(key, ".pub.pem"))} to whoever verifies your evidence.", null);
            });

        Do("settings", "Settings file", () =>
        {
            Directory.CreateDirectory(ConfigDir);
            if (File.Exists(SettingsPath)) File.Copy(SettingsPath, SettingsPath + $".bak-{DateTime.Now:yyyyMMdd-HHmmss}", overwrite: true);
            s.SavedOn = DateTimeOffset.UtcNow;
            s.SavedBy = Environment.UserName;
            var tmp = SettingsPath + ".tmp";
            File.WriteAllText(tmp, s.ToJson());
            File.Move(tmp, SettingsPath, overwrite: true);
            return ($"Saved to {SettingsPath}", null);
        });

        if (s.Classification.Count > 0)
            Do("classification", "Data classification", () =>
            {
                if (!File.Exists(s.Storage.Database)) return ("Will be applied at the first scan", null);
                using var store = new VeraStore(s.Storage.Database);
                var n = ClassificationSync.Apply(s, store);
                return (n > 0 ? $"{n} tag(s) added to the database" : "Already in the database; new hosts get them at their first scan", null);
            });

        Do("schedule", "Scheduled scan", () => Schedule.Install(s, SettingsPath, SetupPaths.VeraExecutable(), ConfigDir, Machine));
        return r;
    }

    private string KeyPath() => s.Reports.SigningKey is { Length: > 0 } k ? k : SetupPaths.DefaultKey(scope);

    private List<string> Folders() => new[] { ConfigDir, Path.GetDirectoryName(s.Storage.Database), s.Storage.Evidence, s.Storage.Bundles }
        .Where(d => !string.IsNullOrWhiteSpace(d)).Select(d => d!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private IEnumerable<string> Referenced()
    {
        if (s.Ai.Enabled) yield return "ai.apiKey";
        foreach (var i in s.Integrations) if (i.Secret is { } n) yield return n;
    }
}

/// <summary>Writes classification from settings into the database for hosts it has seen. Never overwrites a tag set in the app.</summary>
public static class ClassificationSync
{
    public static int Apply(VeraSettings s, VeraStore store, HostInfo? only = null)
    {
        var hosts = only is null ? store.Hosts() : new List<HostInfo> { only };
        var n = 0;
        foreach (var h in hosts)
        {
            var cmp = h.Platform == Platform.Windows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            var have = store.Classifications(h.Id).Select(t => t.Path).ToHashSet(cmp);
            foreach (var c in s.Classification.Where(c => c.Host.Length == 0 ? h.Name.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase) || hosts.Count == 1 : c.Host.Equals(h.Name, StringComparison.OrdinalIgnoreCase)))
            {
                if (have.Contains(c.Path)) continue;
                store.Classify(new ClassificationTag { HostId = h.Id, Path = c.Path, Level = c.Level, SetBy = "setup", SetOn = DateTimeOffset.UtcNow });
                n++;
            }
        }
        return n;
    }
}

/// <summary>systemd timer on Linux, Task Scheduler on Windows. Both run "vera run-scheduled" as root or SYSTEM.</summary>
public static class Schedule
{
    public const string TaskName = @"VERA\Scheduled scan";
    public const string Unit = "vera-scan";

    public static string Describe(ScheduleSettings s) => s.Frequency switch
    {
        "daily" => $"Every day at {s.Time}",
        "monthly" => $"On day {s.DayOfMonth} of every month at {s.Time}",
        _ => $"Every {s.Day} at {s.Time}"
    } + (s.EvidencePack ? ", then a signed evidence pack" : "") + (OperatingSystem.IsWindows() ? " · Task Scheduler, as SYSTEM" : Directory.Exists("/run/systemd/system") ? " · systemd timer, as root" : " · cron, as root");

    public static string OnCalendar(ScheduleSettings s) => s.Frequency switch
    {
        "daily" => $"*-*-* {s.Time}:00",
        "monthly" => $"*-*-{s.DayOfMonth:00} {s.Time}:00",
        _ => $"{s.Day.ToString()[..3]} *-*-* {s.Time}:00"
    };

    public static (string service, string timer) SystemdUnits(ScheduleSettings s, string vera, string settings) => ($"""
        [Unit]
        Description=VERA scheduled access-control scan
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=oneshot
        ExecStart={Quote(vera)} run-scheduled --settings {Quote(settings)}
        Nice=10
        IOSchedulingClass=idle
        TimeoutStartSec=6h
        # VERA only reads the system: what it writes (database, bundles, evidence) is owner-only, and it cannot
        # gain privileges or change /usr, /boot, kernel settings or modules. Home, /tmp and /dev stay visible to the scan.
        UMask=0077
        NoNewPrivileges=yes
        ProtectSystem=true
        ProtectKernelTunables=yes
        ProtectKernelModules=yes
        ProtectControlGroups=yes
        LockPersonality=yes
        RestrictRealtime=yes
        RestrictSUIDSGID=yes
        """, $"""
        [Unit]
        Description=Run the VERA scan on schedule

        [Timer]
        OnCalendar={OnCalendar(s)}
        Persistent=true
        RandomizedDelaySec=300

        [Install]
        WantedBy=timers.target
        """);

    public static string[] SchtasksCreate(ScheduleSettings s, string vera, string settings)
    {
        var a = new List<string> { "/Create", "/F", "/TN", TaskName, "/TR", $"\"{vera}\" run-scheduled --settings \"{settings}\"", "/RU", "SYSTEM", "/RL", "HIGHEST", "/ST", s.Time };
        switch (s.Frequency)
        {
            case "daily": a.AddRange(new[] { "/SC", "DAILY" }); break;
            case "monthly": a.AddRange(new[] { "/SC", "MONTHLY", "/D", s.DayOfMonth.ToString() }); break;
            default: a.AddRange(new[] { "/SC", "WEEKLY", "/D", s.Day.ToString()[..3].ToUpperInvariant() }); break;
        }
        return a.ToArray();
    }

    /// <param name="machine">Only a machine-wide setup touches the system's scheduler; a per-user one writes files and says how to install them.</param>
    public static (string msg, string? cmd) Install(VeraSettings settings, string settingsPath, string? vera, string configDir, bool machine = true)
    {
        var s = settings.Schedule;
        var elevated = SetupPaths.Elevated && machine;
        if (OperatingSystem.IsWindows())
        {
            if (!s.Enabled)
            {
                if (!elevated) return ("Off", null);
                Exec("schtasks.exe", new[] { "/Delete", "/F", "/TN", TaskName }, allowFail: true);
                return ("Off (any earlier task was removed)", null);
            }
            if (vera is null) throw new InvalidOperationException("vera.exe was not found next to this program");
            var args = SchtasksCreate(s, vera, settingsPath);
            var cmd = "schtasks.exe " + string.Join(' ', args.Select(x => x.Contains(' ') || x.Contains('"') ? "\"" + x.Replace("\"", "\\\"") + "\"" : x));
            if (!elevated) return ("Not installed: needs an administrator. Run this in an elevated PowerShell:", cmd);
            Exec("schtasks.exe", args);
            return ($"Task Scheduler: {TaskName}. {Describe(s)}", null);
        }

        var unitDir = elevated ? "/etc/systemd/system" : Path.Combine(configDir, "systemd");
        if (!s.Enabled)
        {
            if (elevated && File.Exists(Path.Combine(unitDir, Unit + ".timer")))
            {
                Exec("systemctl", new[] { "disable", "--now", Unit + ".timer" }, allowFail: true);
                File.Delete(Path.Combine(unitDir, Unit + ".timer"));
                File.Delete(Path.Combine(unitDir, Unit + ".service"));
                Exec("systemctl", new[] { "daemon-reload" }, allowFail: true);
                return ("Off (the earlier timer was removed)", null);
            }
            if (elevated && File.Exists("/etc/cron.d/vera")) { File.Delete("/etc/cron.d/vera"); return ("Off (the earlier cron entry was removed)", null); }
            return ("Off", null);
        }
        if (vera is null) throw new InvalidOperationException("The vera program was not found next to this one");
        if (!Directory.Exists("/run/systemd/system"))
        {
            // no systemd (containers, some minimal installs): cron does the same job
            var line = CronLine(s, vera, settingsPath);
            if (elevated && Directory.Exists("/etc/cron.d"))
            {
                File.WriteAllText("/etc/cron.d/vera", $"# VERA scheduled scan, written by vera setup\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n{line}\n");
                File.SetUnixFileMode("/etc/cron.d/vera", UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
                return ($"cron entry /etc/cron.d/vera (systemd is not running here). {Describe(s).Replace("systemd timer", "cron")}", null);
            }
            return ("systemd is not running here. Add this line to /etc/cron.d/vera as root:", line);
        }
        var (service, timer) = SystemdUnits(s, vera, settingsPath);
        Directory.CreateDirectory(unitDir);
        File.WriteAllText(Path.Combine(unitDir, Unit + ".service"), service);
        File.WriteAllText(Path.Combine(unitDir, Unit + ".timer"), timer);
        if (!elevated)
            return ($"Unit files written to {unitDir}. Install them as root:", $"sudo cp {unitDir}/{Unit}.* /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now {Unit}.timer");
        Exec("systemctl", new[] { "daemon-reload" });
        Exec("systemctl", new[] { "enable", "--now", Unit + ".timer" });
        return ($"systemd timer {Unit}.timer enabled. {Describe(s)}", null);
    }

    public static string CronLine(ScheduleSettings s, string vera, string settings)
    {
        var (h, m) = (s.Time[..2].TrimStart('0').PadLeft(1, '0'), s.Time[3..].TrimStart('0').PadLeft(1, '0'));
        var when = s.Frequency switch { "daily" => $"{m} {h} * * *", "monthly" => $"{m} {h} {s.DayOfMonth} * *", _ => $"{m} {h} * * {(int)s.Day}" };
        return $"{when} root {Quote(vera)} run-scheduled --settings {Quote(settings)}";
    }

    private static string Quote(string p) => p.Contains(' ') ? $"\"{p}\"" : p;

    private static void Exec(string file, string[] args, bool allowFail = false)
    {
        var psi = new ProcessStartInfo(file) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var err = p.StandardError.ReadToEnd() + p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0 && !allowFail) throw new InvalidOperationException($"{file} failed: {err.Trim()}");
    }
}

/// <summary>Turns an analysis outcome into events for integrations.</summary>
public static class Events
{
    public static List<Integrations.VeraEvent> From(Vera.Engine.FindingRegister reg, Vera.Engine.FindingRegister.ApplyResult applied, ScanData d, VeraSettings? s, bool scanCompleted)
    {
        Integrations.VeraEvent E(Finding f, string kind)
        {
            var i = reg.Latest(f.Id);
            return new Integrations.VeraEvent
            {
                Kind = kind, Host = d.Host.Name, FindingId = f.Id, Rating = i?.Rating, Score = i?.Score, Title = f.Title, Target = f.TargetKey, Rule = f.RuleId,
                Recommendation = i?.Recommendation, DataOwner = s?.OwnerOf(d.Host.Name, f.TargetKey, d.Platform), Time = DateTimeOffset.UtcNow
            };
        }
        var list = new List<Integrations.VeraEvent>();
        list.AddRange(applied.New.Select(f => E(f, Integrations.EventKind.FindingNew)));
        list.AddRange(applied.Verified.Select(f => E(f, Integrations.EventKind.FindingVerified)));
        list.AddRange(applied.VerificationFailed.Select(f => E(f, Integrations.EventKind.FindingFailed)));
        list.AddRange(applied.Reopened.Select(f => E(f, Integrations.EventKind.FindingReopened)));
        if (scanCompleted)
        {
            var open = reg.Findings.Where(f => f.HostId == d.Host.Id && Vera.Engine.FindingRegister.IsOpen(f)).Select(f => reg.Latest(f.Id)?.Rating).ToList();
            var sb = new StringBuilder($"{open.Count} open");
            foreach (var r in new[] { Rating.Critical, Rating.High }) if (open.Count(x => x == r) is > 0 and var n) sb.Append($", {n} {r.ToString().ToLowerInvariant()}");
            sb.Append($"; {applied.New.Count} new, {applied.Verified.Count} verified");
            list.Add(new Integrations.VeraEvent { Kind = Integrations.EventKind.ScanCompleted, Host = d.Host.Name, Title = $"Scan of {d.Host.Name} completed", Detail = sb.ToString() });
        }
        return list;
    }
}
