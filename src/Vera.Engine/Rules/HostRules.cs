using Vera.Core;
using Vera.Engine.Access;

namespace Vera.Engine.Rules;

// R11–R14: privilege, identity hygiene and auditing.

public sealed class R11PrivilegedCount : Rule
{
    public override string Id => "R11";
    public override string Name => "Too many privileged accounts";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 3;
    public override string Controls => "ISO 8.2 · CIS 5.4";
    public override string Rationale => "Every account that can become root or Administrator is a full compromise path; keep the set small and known.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var who = new Dictionary<string, string>();   // account id → how
        var extraRoot = new List<string>();
        if (c.P == Platform.Linux)
        {
            foreach (var p in c.D.Principals.Where(p => p.Kind == PrincipalKind.User && p.Uid == 0))
            {
                if (p.Name != "root") { extraRoot.Add(p.Name); who[p.Id] = "UID 0"; }
            }
            foreach (var gname in c.Cfg.PrivilegedGroups.Linux)
                if (c.D.Principals.FirstOrDefault(p => p.Kind == PrincipalKind.Group && p.Name == gname) is { } g)
                    foreach (var u in c.D.EffectiveUsers(g.Id)) if (u != "uid:0") who.TryAdd(u, $"member of {gname}");
            foreach (var r in c.D.SudoRules.Where(r => r.AllCommands))
                foreach (var pid in r.PrincipalIds)
                {
                    var p = c.D.Principal(pid);
                    if (p?.Kind == PrincipalKind.Group) { foreach (var u in c.D.EffectiveUsers(pid)) if (u != "uid:0") who.TryAdd(u, $"sudo ALL via {r.Who} ({r.Key})"); }
                    else if (pid != "uid:0") who.TryAdd(pid, $"sudo ALL ({r.Key})");
                }
        }
        else
        {
            // entries are SIDs or group names (setup lets people type "Domain Admins" or "CONTOSO\\Server Admins")
            foreach (var g in c.Cfg.PrivilegedGroups.Windows.Select(x => c.D.Principals.FirstOrDefault(p => p.Kind == PrincipalKind.Group &&
                         (p.Id == x || p.Name.Equals(x, StringComparison.OrdinalIgnoreCase) || p.Name.EndsWith("\\" + x, StringComparison.OrdinalIgnoreCase)))?.Id ?? x).Distinct())
                foreach (var u in c.D.EffectiveUsers(g)) who.TryAdd(u, $"member of {c.D.NameOf(g)}" + (c.D.MembersOf(g).Contains(u) ? "" : " (nested)"));
            foreach (var g in new[] { WellKnown.Administrators })
                foreach (var dg in c.D.UnexpandedGroupsIn(g)) who.TryAdd(dg, $"domain group in {c.D.NameOf(g)}: every member of it is an administrator (members not read)");
        }
        if (who.Count <= c.Cfg.PrivilegedThreshold && extraRoot.Count == 0) yield break;

        var title = extraRoot.Count > 0
            ? $"{who.Count} accounts can act as root, including a second UID 0 account ({string.Join(", ", extraRoot)})"
            : $"{who.Count} accounts hold administrative rights (threshold {c.Cfg.PrivilegedThreshold})";
        var ob = New(c, TargetType.Host, c.D.Host.Name, title,
            "Remove administrative rights from accounts that do not need them daily; use separate admin accounts; delete extra UID 0 accounts.",
            c.P == Platform.Linux ? (extraRoot.Count > 0 ? $"userdel {Shell.Posix(extraRoot[0])}   # after confirming nothing depends on it" : "gpasswd -d <user> sudo")
                                  : "Remove-LocalGroupMember -Group 'Administrators' -Member '<user>'",
            impact: c.Cls.Highest == Classification.Unclassified ? Classification.Internal : c.Cls.Highest);
        foreach (var kv in who.OrderBy(k => c.D.NameOf(k.Key))) ob.Evidence[c.D.NameOf(kv.Key)] = kv.Value;
        ob.Evidence["threshold"] = c.Cfg.PrivilegedThreshold.ToString();
        ob.AffectedCount = who.Count;
        yield return ob;
    }
}

public sealed class R12DormantAccount : Rule
{
    public override string Id => "R12";
    public override string Name => "Dormant account with access";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 3;
    public override string Controls => "ISO 5.16, 5.18 · CIS 5.3";
    public override string Rationale => "Accounts nobody uses are accounts nobody watches. A locked Linux password does not stop SSH key logins.";

    private static readonly string[] BuiltInDisabled = { "-501", "-503", "-504" };

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var cutoff = Time.Unix(c.Now) - c.Cfg.DormantDays * 86400L;
        foreach (var p in c.D.Principals.Where(p => p.Kind == PrincipalKind.User && p.Resolved))
        {
            if (c.P == Platform.Linux && (p.Uid is < 1000 || p.Uid == 65534)) continue;
            if (c.P == Platform.Windows && BuiltInDisabled.Any(s => p.Id.EndsWith(s))) continue;
            var state = new List<string>();
            if (!p.Enabled) state.Add("disabled");
            if (p.Locked) state.Add("password locked");
            if (p.Expired) state.Add("expired");
            if (p.LastLogon is { } ll && ll < cutoff) state.Add($"last logon {(Time.Unix(c.Now) - ll) / 86400} days ago");
            if (state.Count == 0) continue;

            var access = new List<string>();
            if (c.P == Platform.Linux)
            {
                var keys = c.D.SshKeys.Count(k => k.AccountId == p.Id);
                if (p.HasLoginShell && keys > 0) access.Add($"login shell {p.Shell} and {keys} authorized SSH key(s)");
                var sudo = c.D.SudoRules.Where(r => r.PrincipalIds.Contains(p.Id) || r.PrincipalIds.Any(g => c.D.MembersOf(g).Contains(p.Id))).ToList();
                if (sudo.Count > 0) access.Add($"sudo rights ({sudo[0].Key})");
                var id = PosixIdentity.For(c.D, p.Id);
                var groups = id.Gids.Where(g => c.ReferencedPrincipals.Contains("gid:" + g) && g != p.Gid).Select(g => c.D.NameOf("gid:" + g)).ToList();
                if (groups.Count > 0) access.Add("member of " + string.Join(", ", groups));
                if (c.ReferencedPrincipals.Contains(p.Id)) access.Add("named in permissions");
            }
            else
            {
                var id = WinIdentity.For(c.D, p.Id, false);
                var groups = id.Sids.Where(s => s != p.Id && c.ReferencedPrincipals.Contains(s) && !c.IsBroadSid(s) && s != WellKnown.Interactive).Select(s => c.D.NameOf(s)).ToList();
                if (groups.Count > 0) access.Add("member of " + string.Join(", ", groups));
                if (c.ReferencedPrincipals.Contains(p.Id)) access.Add("named in permissions");
            }
            if (access.Count == 0) continue;
            var ob = New(c, TargetType.Account, p.Id, $"{p.Name} is {string.Join(", ", state)} but still has access",
                c.P == Platform.Linux ? "Remove the account from groups, delete its authorized keys and sudo rules, or delete the account." : "Remove the account from groups or delete it.",
                c.P == Platform.Linux ? $"usermod -L -s /usr/sbin/nologin {Shell.Posix(p.Name)} && rm {Shell.Posix((p.Home ?? "/home/" + p.Name) + "/.ssh/authorized_keys")}" : $"Remove-LocalGroupMember -Group '<group>' -Member {Shell.Pwsh(p.Name)}",
                p.Id, impact: c.HighestFor(new[] { p.Id }.Concat(c.D.GroupsOf(p.Id))));
            ob.Evidence["state"] = string.Join(", ", state);
            ob.Evidence["access"] = string.Join("; ", access);
            yield return ob;
        }
    }
}

public sealed class R13NotAudited : Rule
{
    public override string Id => "R13";
    public override string Name => "Sensitive folder not audited";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 3;
    public override string Controls => "ISO 8.15 · CIS 8.2";
    public override string Rationale => "Without auditing, nobody can answer who changed or read sensitive data after the fact.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        foreach (var (path, level) in c.Cls.Tags.Where(t => t.Value is Classification.Confidential or Classification.Restricted))
        {
            var o = c.D.Get(path);
            if (o is null || !o.IsDir) continue;
            if (c.P == Platform.Windows)
            {
                var s = c.D.SetOf(o);
                if (!s.SaclRead) { c.CannotEvaluate.Add(new() { RuleId = Id, TargetType = TargetType.Object, TargetKey = path, Reason = "SACL not readable (needs SeSecurityPrivilege)" }); continue; }
                const uint need = FileRights.WriteData | FileRights.Delete | FileRights.WriteDac;
                var audited = s.AuditEntries.Where(e => e.Kind == EntryKind.AuditSuccess && (e.Flags & AceFlags.InheritOnly) == 0)
                                            .Aggregate(0u, (m, e) => m | FileRights.MapGeneric(e.Bits));
                if ((audited & need) == need) continue;
                var ob = New(c, TargetType.Object, path, $"{level} folder {path} is not audited for writes, deletes and permission changes",
                    "Add a SACL auditing successful Write, Delete and Change permissions for Everyone.",
                    $"$acl = Get-Acl {Shell.Pwsh(path)} -Audit; $acl.AddAuditRule((New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone','Write,Delete,ChangePermissions','ContainerInherit,ObjectInherit','None','Success'))); Set-Acl {Shell.Pwsh(path)} $acl");
                ob.Evidence["sacl"] = s.HasSacl ? "present but incomplete" : "none";
                yield return ob;
            }
            else
            {
                if (!c.D.Host.Audit.ConfigReadable) { c.CannotEvaluate.Add(new() { RuleId = Id, TargetType = TargetType.Object, TargetKey = path, Reason = "audit rules not readable (needs root)" }); continue; }
                var w = c.D.Host.Audit.Watches.FirstOrDefault(x => PathUtil.IsUnderOrEqual(path, x.Path, Platform.Linux) && x.Perms.Contains('w') && x.Perms.Contains('a'));
                if (w is not null) continue;
                var key = "vera-" + System.Text.RegularExpressions.Regex.Replace(PathUtil.Name(path).ToLowerInvariant(), "[^a-z0-9._-]+", "-");
                key = key.Length > 31 ? key[..31] : key;   // auditctl's own limit
                var ob = New(c, TargetType.Object, path, $"{level} folder {path} has no auditd watch rule",
                    "Add a persistent auditd watch for writes and attribute changes.",
                    $"auditctl -w {Shell.Posix(path)} -p wa -k {key} && echo {Shell.Posix($"-w {path} -p wa -k {key}")} >> /etc/audit/rules.d/vera.rules");
                ob.Evidence["auditd"] = c.D.Host.Audit.Enabled ? "running" : "not running";
                ob.Evidence["watch rules"] = c.D.Host.Audit.Watches.Count.ToString();
                yield return ob;
            }
        }
    }
}

public sealed class R14HostAuditing : Rule
{
    public override string Id => "R14";
    public override string Name => "Host auditing inadequate";
    public override Platform[] Platforms => Both;
    public override int BaseLikelihood => 3;
    public override string Controls => "ISO 8.15, 8.16 · CIS 8.2, 8.3";
    public override string Rationale => "History depends on logging being on and on logs being kept long enough to be read.";

    public override IEnumerable<Observation> Evaluate(RuleContext c)
    {
        var a = c.D.Host.Audit;
        if (!a.ConfigReadable) { c.CannotEvaluate.Add(new() { RuleId = Id, TargetType = TargetType.Host, TargetKey = c.D.Host.Name, Reason = "audit configuration not readable" }); yield break; }
        var reasons = new List<string>();
        var mb = a.LogCapacityBytes / (1024 * 1024);
        if (c.P == Platform.Windows)
        {
            if (!a.Enabled) reasons.Add("File System auditing does not record Success");
            if (a.LogCapacityBytes < c.Cfg.AuditLogMinBytes) reasons.Add($"Security log maximum is {mb} MB (minimum {c.Cfg.AuditLogMinBytes / 1048576} MB)");
        }
        else
        {
            if (!a.Installed) reasons.Add("auditd is not installed");
            else if (!a.Enabled) reasons.Add("auditd is not running");
            if (a.Installed && a.LogCapacityBytes < c.Cfg.AuditLogMinBytes) reasons.Add($"audit log space is {mb} MB (minimum {c.Cfg.AuditLogMinBytes / 1048576} MB)");
            if (!a.JournalPersistent) reasons.Add("journald keeps logs in memory only");
        }
        if (reasons.Count == 0) yield break;
        var ob = New(c, TargetType.Host, c.D.Host.Name, $"Auditing on {c.D.Host.Name} is inadequate: {reasons[0]}",
            c.P == Platform.Windows ? "Enable Success auditing for File System and raise the Security log to at least 192 MB." : "Install and enable auditd, size its logs to at least 192 MB in total, and make journald persistent.",
            c.P == Platform.Windows ? "auditpol /set /subcategory:\"File System\" /success:enable; wevtutil sl Security /ms:201326592"
                                    : "apt install auditd && systemctl enable --now auditd; sed -i 's/^#\\?Storage=.*/Storage=persistent/' /etc/systemd/journald.conf && systemctl restart systemd-journald",
            impact: c.Cls.Highest == Classification.Unclassified ? Classification.Internal : c.Cls.Highest);
        for (var i = 0; i < reasons.Count; i++) ob.Evidence[$"reason {i + 1}"] = reasons[i];
        yield return ob;
    }
}
