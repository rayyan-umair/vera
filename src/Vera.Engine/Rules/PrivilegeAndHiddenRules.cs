using Vera.Core;
using Vera.Engine.Access;

namespace Vera.Engine.Rules;

// R15–R23: Linux privilege paths and hidden data.

public sealed class R15Setuid : Rule
{
    public override string Id => "R15";
    public override string Name => "Unexpected setuid or setgid file";
    public override Platform[] Platforms => LinuxOnly;
    public override int BaseLikelihood => 4;
    public override string Controls => "ISO 8.2, 8.18 · CIS 3.3";
    public override string Rationale => "A setuid program runs with its owner's privileges for whoever starts it; one that no package installed is not maintained by anyone.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var o in c.Targets.Where(o => o.Type == ObjectType.File))
        {
            var s = c.D.SetOf(o);
            if (!Modes.IsSetuid(s.Mode) && !Modes.IsSetgid(s.Mode)) continue;
            var inSystem = c.Cfg.SetuidSystemPrefixes.Any(p => o.Path.StartsWith(p));
            if (o.Package is not null && inSystem) continue;
            if (c.InBaseline(Id, o.Path)) continue;
            var bit = Modes.IsSetuid(s.Mode) ? $"setuid {c.D.NameOf(s.OwnerId)}" : $"setgid {c.D.NameOf(s.GroupId)}";
            var why = o.Package is null ? "no package owns it" : "it lies outside the system directories";
            var ob = New(c, TargetType.Object, o.Path, $"{o.Path} is {bit} and {why}",
                "Remove the setuid/setgid bit unless the program is required, reviewed and owned by a package.",
                $"chmod u-s,g-s {Shell.Posix(o.Path)}");
            ob.Evidence["mode"] = Modes.ToString(s.Mode, o.Type, s.HasExtendedAcl);
            ob.Evidence["package"] = o.Package ?? "(none)";
            ob.Evidence["format"] = o.Exec.ToString();
            yield return ob;
        }
    }
}

public sealed class R16Capability : Rule
{
    public override string Id => "R16";
    public override string Name => "Dangerous file capability";
    public override Platform[] Platforms => LinuxOnly;
    public override int BaseLikelihood => 4;
    public override string Controls => "ISO 8.2, 8.18";
    public override string Rationale => "Capabilities such as cap_setuid or cap_dac_override give a program most of root's power without the setuid bit showing in ls.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var o in c.Targets.Where(o => o.Capabilities is { Length: > 0 }))
        {
            var caps = o.Capabilities!.Split('=')[0].Split(',').Select(x => x.Trim().ToLowerInvariant());
            var bad = caps.Where(c.Cfg.DangerousCapabilities.Contains).ToList();
            if (bad.Count == 0 || c.InBaseline(Id, o.Path)) continue;
            var ob = New(c, TargetType.Object, o.Path, $"{o.Path} has {string.Join(", ", bad)}",
                "Remove the capability, or replace the program with one that drops privileges explicitly.", $"setcap -r {Shell.Posix(o.Path)}");
            ob.Evidence["capabilities"] = o.Capabilities!;
            ob.Evidence["package"] = o.Package ?? "(none)";
            yield return ob;
        }
    }
}

public sealed class R17Sudo : Rule
{
    public override string Id => "R17";
    public override string Name => "Over-broad sudo rule";
    public override Platform[] Platforms => LinuxOnly;
    public override int BaseLikelihood => 4;
    public override string Controls => "ISO 8.2, 5.15 · CIS 5.4";
    public override string Rationale => "Editors, pagers and interpreters run through sudo can start a root shell; NOPASSWD removes the last check.";

    private static readonly HashSet<string> DefaultWho = new() { "%sudo", "%admin", "%wheel", "root" };

    /// <summary>Programs that can start a shell whatever their arguments (editors, pagers, interpreters, shells).</summary>
    private static readonly HashSet<string> AlwaysShell = new()
    {
        "vi", "vim", "nvim", "view", "nano", "pico", "ed", "emacs", "less", "more", "man", "most", "perl", "ruby", "lua", "php", "node",
        "bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "env", "script", "expect", "gdb", "busybox", "socat", "nc", "awk", "gawk", "mawk"
    };

    /// <summary>
    /// Editors, pagers and interpreters always count. Other shell-capable tools (find, tar, rsync, git…) count only when the
    /// rule leaves their arguments open: no arguments, or a wildcard. A fixed argument list is the narrowed form the recommendation asks for.
    /// </summary>
    public static bool ShellCapable(RuleContext c, string cmd)
    {
        var parts = cmd.Trim().Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts[0] == "ALL") return false;
        var b = Path.GetFileName(parts[0]);
        if (AlwaysShell.Contains(b) || b.StartsWith("python")) return true;
        var listed = c.Cfg.ShellPrograms.Any(sp => b == sp || (sp.EndsWith('*') && b.StartsWith(sp[..^1])));
        var openArgs = parts.Length == 1 || parts[1].Contains('*');
        return listed && openArgs;
    }

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var r in c.D.SudoRules)
        {
            var isDefault = DefaultWho.Contains(r.Who) && r.SourceFile == "/etc/sudoers" && !r.NoPasswd;
            if (isDefault || c.InBaseline(Id, r.Key)) continue;
            var reasons = new List<string>();
            var individual = !r.Who.StartsWith('%') && r.Who != "ALL";
            if (r.AllCommands && individual && r.Who != "root") reasons.Add("grants ALL commands to an individual");
            if (r.AllCommands && r.Who == "ALL") reasons.Add("grants ALL commands to every user");
            if (r.NoPasswd && !c.Cfg.ServiceAccounts.Contains(r.Who)) reasons.Add("NOPASSWD");
            var shells = r.Commands.Where(cmd => ShellCapable(c, cmd)).Select(cmd => Path.GetFileName(cmd.Trim().Split(' ')[0])).ToList();
            if (shells.Count > 0) reasons.Add($"allows {string.Join(", ", shells.Distinct())}, which can start a shell");
            if (reasons.Count == 0) continue;
            var who = r.Who.StartsWith('%') ? "group " + r.Who[1..] : r.Who;
            var ob = New(c, TargetType.SudoRule, r.Key, $"{who} can run {(r.AllCommands ? "any command" : string.Join(", ", r.Commands.Select(x => Path.GetFileName(x.Split(' ')[0]))))} as {r.RunAs}{(r.NoPasswd ? " without a password" : "")}",
                "Narrow the rule to specific, non-interactive commands with fixed arguments, and require a password. Edit only with visudo.",
                $"visudo -f {Shell.Posix(r.SourceFile)}   # line {r.Line}",
                r.PrincipalIds.FirstOrDefault(), impact: c.HighestFor(r.PrincipalIds));
            ob.Evidence["rule"] = r.Text;
            ob.Evidence["file"] = $"{r.SourceFile}, line {r.Line}";
            ob.Evidence["reasons"] = string.Join("; ", reasons);
            yield return ob;
        }
    }
}

public sealed class R18SshKeys : Rule
{
    public override string Id => "R18";
    public override string Name => "Unsafe SSH authorized keys";
    public override Platform[] Platforms => LinuxOnly;
    public override int BaseLikelihood => 3;
    public override string Controls => "ISO 5.16, 5.17";
    public override string Rationale => "An authorized key is a password that never expires; anyone who can write the file can add their own.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var byFp = c.D.SshKeys.GroupBy(k => k.Fingerprint).Where(g => g.Select(k => k.AccountId).Distinct().Count() > 1).ToDictionary(g => g.Key, g => g.Select(k => k.AccountId).Distinct().ToList());
        // a baselined authorized_keys file is known and accepted; the rest of the account's keys are still checked
        foreach (var g in c.D.SshKeys.Where(k => !c.InBaseline(Id, k.File)).GroupBy(k => k.AccountId))
        {
            var acct = c.D.Principal(g.Key);
            var reasons = new List<string>();
            foreach (var k in g)
            {
                if ((k.FileMode & 0x12) != 0) reasons.Add($"{k.File} is writable by group or others ({Convert.ToString(k.FileMode & 0x1FF, 8)})");
                if ((k.DirMode & 0x12) != 0) reasons.Add($"{Path.GetDirectoryName(k.File)} is writable by group or others ({Convert.ToString(k.DirMode & 0x1FF, 8)})");
                if (k.FileOwnerId is not null && k.FileOwnerId != g.Key && k.FileOwnerId != "uid:0") reasons.Add($"{k.File} is owned by {c.D.NameOf(k.FileOwnerId)}");
                if (byFp.TryGetValue(k.Fingerprint, out var accts)) reasons.Add($"key {AccessService.Short(k.Fingerprint)} also opens {string.Join(", ", accts.Where(a => a != g.Key).Select(c.D.NameOf))}");
            }
            if (acct?.Uid == 0) reasons.Add($"root accepts {g.Count()} SSH key(s) directly");
            if (reasons.Count == 0) continue;
            var name = acct?.Name ?? g.Key;
            var ob = New(c, TargetType.Account, g.Key, $"SSH keys for {name}: {reasons.Distinct().First()}",
                "Restrict authorized_keys to mode 600 and its folder to 700, owned by the account; log in as a named user and use sudo instead of root keys; never share a key between accounts.",
                acct?.Uid == 0 ? "mv /root/.ssh/authorized_keys /root/.ssh/authorized_keys.disabled   # and set PermitRootLogin no" : $"chmod 700 {Shell.Posix(Path.GetDirectoryName(g.First().File)!)} && chmod 600 {Shell.Posix(g.First().File)}",
                g.Key, impact: acct?.Uid == 0 ? (c.Cls.Highest == Classification.Unclassified ? Classification.Internal : c.Cls.Highest) : c.HighestFor(new[] { g.Key }));
            ob.Evidence["keys"] = string.Join("; ", g.Select(k => $"{k.KeyType} {AccessService.Short(k.Fingerprint)}{(k.Comment is null ? "" : " " + k.Comment)}"));
            ob.Evidence["reasons"] = string.Join("; ", reasons.Distinct());
            ob.AffectedCount = g.Count();
            yield return ob;
        }
    }
}

public sealed class R19HiddenExecutable : Rule
{
    public override string Id => "R19";
    public override string Name => "Hidden executable in a writable location";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 4;
    public override string Controls => "ISO 8.7";
    public override string Rationale => "Programs hidden in places anyone can write are a classic staging pattern. VERA reports the exposure; it does not judge whether the file is malicious.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var temps = c.Cfg.TempPaths.For(c.P);
        foreach (var o in c.Targets.Where(o => o.Type == ObjectType.File && o.Exec is ExecFormat.Elf or ExecFormat.Pe))
        {
            var inTemp = temps.Any(t => PathUtil.IsStrictlyUnder(o.Path, t, c.P));
            var parentWW = false;
            if (c.P == Platform.Linux && c.D.Get(o.ParentPath ?? "") is { } par)
            {
                var ps = c.D.SetOf(par);
                parentWW = (ps.Entries.FirstOrDefault(e => e.Kind == EntryKind.Other)?.Bits & 2) != 0;
            }
            if (!inTemp && !parentWW) continue;
            var hiddenAlongPath = c.D.Ancestors(o).TakeWhile(a => !temps.Any(t => string.Equals(a.Path, t, StringComparison.OrdinalIgnoreCase))).Any(a => a.IsHidden || PathUtil.IsOddName(a.Name));
            var hidden = o.IsHidden || PathUtil.IsOddName(o.Name) || hiddenAlongPath || (c.P == Platform.Windows && (o.Attributes & (ObjAttr.Hidden | ObjAttr.System)) != 0);
            if (!hidden || c.InBaseline(Id, o.Path)) continue;
            var how = PathUtil.IsOddName(o.Name) ? $"an odd name (\"{o.Name}\")" : o.IsHidden ? "a hidden name" : "a hidden parent folder";
            var ob = New(c, TargetType.Object, o.Path, $"Hidden {o.Exec.ToString().ToUpperInvariant()} executable {o.Path}",
                "Identify the owner and purpose of the file. If nobody can, preserve a copy for investigation and remove it.",
                c.P == Platform.Linux ? $"sha256sum {Shell.Posix(o.Path)}; mkdir -p /root/vera-quarantine && mv {Shell.Posix(o.Path)} /root/vera-quarantine/" : $"Get-FileHash {Shell.Pwsh(o.Path)}; Move-Item {Shell.Pwsh(o.Path)} C:\\VeraQuarantine\\");
            ob.Evidence["format"] = o.Exec.ToString();
            ob.Evidence["hidden by"] = how;
            ob.Evidence["size"] = $"{o.Size:N0} bytes";
            ob.Evidence["owner"] = c.D.NameOf(c.D.SetOf(o).OwnerId);
            ob.Evidence["modified"] = Time.FromUnix(o.Mtime).ToString("yyyy-MM-dd HH:mm 'UTC'");
            yield return ob;
        }
        if (c.P == Platform.Windows)
            foreach (var s in c.D.Streams.Where(s => s.Exec == ExecFormat.Pe))
            {
                var ob = New(c, TargetType.Object, s.Path + ":" + s.Name, $"Executable hidden in alternate data stream {s.Path}:{s.Name}",
                    "Inspect the stream, then remove it.", $"Remove-Item -Path {Shell.Pwsh(s.Path)} -Stream {Shell.Pwsh(s.Name)}", impactPath: s.Path);
                ob.Evidence["stream"] = s.Name;
                ob.Evidence["size"] = $"{s.Size:N0} bytes";
                yield return ob;
            }
    }
}

public sealed class R20TempMounts : Rule
{
    public override string Id => "R20";
    public override string Name => "Temp mount allows setuid or execution";
    public override Platform[] Platforms => LinuxOnly;
    public override int BaseLikelihood => 3;
    public override string Controls => "ISO 8.9 · CIS 4.1";
    public override string Rationale => "World-writable temporary storage that allows execution and setuid is where dropped programs run from.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var reasons = new List<string>();
        foreach (var t in c.Cfg.TempPaths.Linux)
        {
            if (c.D.Get(t) is null && c.D.Mounts.All(m => m.Mountpoint != t)) continue;
            var m = c.D.Mounts.FirstOrDefault(x => x.Mountpoint == t);
            if (m is null)
            {
                var parent = c.D.MountFor(t);
                var opts = parent?.Options.Where(o => o is "nosuid" or "noexec" or "nodev").ToList() ?? new List<string>();
                var missingP = new[] { "nosuid", "noexec" }.Where(o => !opts.Contains(o)).ToList();
                if (missingP.Count > 0) reasons.Add($"{t} is not a separate mount and inherits {parent?.Mountpoint ?? "/"} without {string.Join(" or ", missingP)}");
                continue;
            }
            var missing = new[] { "nosuid", "noexec" }.Where(o => !m.Has(o)).ToList();
            if (missing.Count > 0) reasons.Add($"{t} ({m.FsType}) lacks {string.Join(" and ", missing)}");
        }
        if (reasons.Count == 0) yield break;
        var ob = New(c, TargetType.Host, c.D.Host.Name, $"Temporary storage allows execution: {reasons[0]}",
            "Mount /tmp, /var/tmp and /dev/shm as separate file systems with nosuid,nodev,noexec.",
            "mount -o remount,nosuid,nodev,noexec /dev/shm   # and add tmpfs /tmp with nosuid,nodev,noexec to /etc/fstab",
            impact: Classification.Internal);
        for (var i = 0; i < reasons.Count; i++) ob.Evidence[$"mount {i + 1}"] = reasons[i];
        yield return ob;
    }
}

public sealed class R21ImmutableFile : Rule
{
    public override string Id => "R21";
    public override string Name => "Immutable or append-only file";
    public override Platform[] Platforms => LinuxOnly;
    public override int BaseLikelihood => 2;
    public override string Controls => "ISO 8.9";
    public override string Rationale => "The immutable attribute blocks even root, so it can stop remediation and keep planted files in place.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var o in c.Targets.Where(o => (o.Attributes & (ObjAttr.Immutable | ObjAttr.AppendOnly)) != 0))
        {
            if (c.InBaseline(Id, o.Path)) continue;
            var attr = (o.Attributes & ObjAttr.Immutable) != 0 ? "immutable" : "append-only";
            var ob = New(c, TargetType.Object, o.Path, $"{o.Path} is {attr}",
                "Confirm who set the attribute and why; remove it unless it is part of a documented hardening baseline.",
                $"chattr -{(attr == "immutable" ? "i" : "a")} {Shell.Posix(o.Path)}");
            ob.Evidence["attribute"] = attr;
            ob.Evidence["owner"] = c.D.NameOf(c.D.SetOf(o).OwnerId);
            yield return ob;
        }
    }
}

public sealed class R22AlternateStream : Rule
{
    public override string Id => "R22";
    public override string Name => "Alternate data stream in sensitive folder";
    public override Platform[] Platforms => WindowsOnly;
    public override int BaseLikelihood => 2;
    public override string Controls => "ISO 8.3";
    public override string Rationale => "Named streams hide data from Explorer and dir; in sensitive folders they can carry data out of sight.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var s in c.D.Streams.Where(s => !s.Name.Equals("Zone.Identifier", StringComparison.OrdinalIgnoreCase) && s.Name != "" && c.Cls.IsSensitive(s.Path)))
        {
            if (c.InBaseline(Id, s.Path)) continue;
            var ob = New(c, TargetType.Object, s.Path + ":" + s.Name, $"Hidden stream {s.Name} ({s.Size:N0} bytes) on {s.Path}",
                "Inspect the stream contents and remove it if it has no business purpose.", $"Get-Content {Shell.Pwsh(s.Path)} -Stream {Shell.Pwsh(s.Name)} | Select -First 5; Remove-Item {Shell.Pwsh(s.Path)} -Stream {Shell.Pwsh(s.Name)}",
                impactPath: s.Path);
            ob.Evidence["stream"] = s.Name;
            ob.Evidence["format"] = s.Exec.ToString();
            yield return ob;
        }
    }
}

public sealed class R23OpenHome : Rule
{
    public override string Id => "R23";
    public override string Name => "Home folder open to others";
    public override Platform[] Platforms => LinuxOnly;
    public override int BaseLikelihood => 3;
    public override string Controls => "ISO 5.15, 8.3";
    public override string Rationale => "Home folders hold keys, history and personal data; other users should not be able to list or enter them.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var p in c.D.Principals.Where(p => p.Kind == PrincipalKind.User && p.Uid >= 1000 && p.Uid != 65534 && p.Home is not null))
        {
            var o = c.D.Get(p.Home!);
            if (o is null || !o.IsDir || c.InBaseline(Id, o.Path)) continue;
            var s = c.D.SetOf(o);
            if (PosixAccess.IdOf(s.OwnerId) != p.Uid) continue;
            var other = s.Entries.FirstOrDefault(e => e.Kind == EntryKind.Other)?.Bits ?? 0;
            var reasons = new List<string>();
            if ((other & 5) != 0) reasons.Add($"other has {Modes.Rwx(other)}");
            var mask = s.Entries.FirstOrDefault(e => e.Kind == EntryKind.Mask)?.Bits ?? 7;
            foreach (var e in s.Entries.Where(e => e.Kind is EntryKind.Group or EntryKind.GroupObj))
            {
                var gid = e.Kind == EntryKind.GroupObj ? PosixAccess.IdOf(s.GroupId) : PosixAccess.IdOf(e.PrincipalId);
                if (c.IsBroadGid(gid) && ((s.HasExtendedAcl ? e.Bits & mask : e.Bits) & 5) != 0) reasons.Add($"broad group {c.D.NameOf("gid:" + gid)} can enter");
            }
            if (reasons.Count == 0) continue;
            var ob = New(c, TargetType.Object, o.Path, $"Home folder {o.Path} ({p.Name}) is open to other users",
                "Set home folders to 750 or 700, and set HOME_MODE 0750 in /etc/login.defs for new accounts.", $"chmod 750 {Shell.Posix(o.Path)}", p.Id);
            ob.Evidence["mode"] = Modes.ToString(s.Mode, o.Type, s.HasExtendedAcl);
            ob.Evidence["why"] = string.Join("; ", reasons);
            ob.AffectedCount = Math.Max(1, c.DescendantCount(o));
            yield return ob;
        }
    }
}
