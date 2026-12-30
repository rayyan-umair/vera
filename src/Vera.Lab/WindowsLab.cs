using Vera.Collect.Windows;
using Vera.Core;

namespace Vera.Lab;

/// <summary>
/// The Windows lab from section 11.1 as a deterministic fixture. Every descriptor is written as SDDL and parsed by
/// the same <see cref="Descriptor"/> code the live collector uses. Pass 2 applies the same fixes as lab/windows/fix-lab.ps1.
/// Clearly synthetic: host WIN-LAB-01 does not exist; on a real Windows VM run seed-lab.ps1 and `vera scan` instead.
/// </summary>
public static class WindowsLab
{
    public const string Host = "WIN-LAB-01";
    public const string Dom = "S-1-5-21-1004336348-1177238915-682003330";
    public static string Sid(int rid) => $"{Dom}-{rid}";

    public static readonly string Administrator = Sid(500), John = Sid(1001), Sarah = Sid(1002), Mike = Sid(1003), OldTemp = Sid(1004), Contractor1 = Sid(1005),
        SvcDeploy = Sid(1006), Amir = Sid(1010), Beth = Sid(1011), Chen = Sid(1012), Dana = Sid(1013), Eli = Sid(1014),
        FinanceUsers = Sid(1100), PayrollAccess = Sid(1101), HrUsers = Sid(1102), Contractors = Sid(1103), LabAdmins = Sid(1104);

    private const string Sys = "(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)";
    private const string SysFile = "(A;ID;FA;;;SY)(A;ID;FA;;;BA)";

    public static ScanData Build(int pass = 1, DateTimeOffset? at = null)
    {
        var t = at ?? (pass == 1 ? new DateTimeOffset(2026, 12, 11, 15, 2, 0, TimeSpan.Zero) : new DateTimeOffset(2026, 12, 11, 17, 41, 0, TimeSpan.Zero));
        var d = new ScanData();
        d.Host = new HostInfo
        {
            Id = "win-7f3a19c2d4e1", Name = Host, Platform = Platform.Windows, OsVersion = "Windows Server 2022 Datacenter (fixture)", Domain = "LAB",
            Audit = new AuditState { Installed = true, Enabled = pass == 2, LogCapacityBytes = pass == 2 ? 201326592 : 20971520, ConfigReadable = true },
            RootPath = new() { @"C:\Windows\system32", @"C:\Windows", @"C:\Windows\System32\Wbem", @"C:\Tools\bin" }
        };
        long ts = t.ToUnixTimeSeconds() - 86400 * 40;

        void P(string id, string name, PrincipalKind k, bool enabled = true, long? lastLogon = null, bool resolved = true) =>
            d.Principals.Add(new Principal { Id = id, Name = name, Kind = k, Enabled = enabled, LastLogon = lastLogon, Resolved = resolved });
        P(Administrator, $@"{Host}\Administrator", PrincipalKind.User, lastLogon: t.ToUnixTimeSeconds() - 3600);
        P(John, $@"{Host}\John", PrincipalKind.User, lastLogon: t.ToUnixTimeSeconds() - 86400);
        P(Sarah, $@"{Host}\Sarah", PrincipalKind.User, lastLogon: t.ToUnixTimeSeconds() - 7200);
        P(OldTemp, $@"{Host}\Old-Temp", PrincipalKind.User, enabled: false, lastLogon: t.ToUnixTimeSeconds() - 86400 * 210);
        P(Contractor1, $@"{Host}\Contractor1", PrincipalKind.User, lastLogon: t.ToUnixTimeSeconds() - 86400 * 3);
        P(SvcDeploy, $@"{Host}\svc-deploy", PrincipalKind.User, lastLogon: t.ToUnixTimeSeconds() - 600);
        foreach (var (sid, n) in new[] { (Amir, "it-amir"), (Beth, "it-beth"), (Chen, "it-chen"), (Dana, "it-dana"), (Eli, "it-eli") })
            P(sid, $@"{Host}\{n}", PrincipalKind.User, lastLogon: t.ToUnixTimeSeconds() - 86400 * 2);
        if (pass == 1) P(Mike, Mike, PrincipalKind.User, resolved: false);   // deleted account: SID no longer resolves
        foreach (var (sid, n) in new[] { (FinanceUsers, "Finance-Users"), (PayrollAccess, "Payroll-Access"), (HrUsers, "HR-Users"), (Contractors, "Contractors"), (LabAdmins, "Lab-Admins") })
            P(sid, $@"{Host}\{n}", PrincipalKind.Group);
        foreach (var (sid, n) in new[] { (WellKnown.Administrators, @"BUILTIN\Administrators"), (WellKnown.Users, @"BUILTIN\Users"), (WellKnown.Guests, @"BUILTIN\Guests"), (WellKnown.BackupOperators, @"BUILTIN\Backup Operators") })
            P(sid, n, PrincipalKind.Group);
        foreach (var (sid, n) in new[] { (WellKnown.Everyone, "Everyone"), (WellKnown.AuthenticatedUsers, @"NT AUTHORITY\Authenticated Users"), (WellKnown.System, @"NT AUTHORITY\SYSTEM"), (WellKnown.CreatorOwner, "CREATOR OWNER"), (WellKnown.Interactive, @"NT AUTHORITY\INTERACTIVE") })
            P(sid, n, PrincipalKind.WellKnown);

        void M(string g, string m) => d.Memberships.Add(new Membership { GroupId = g, MemberId = m });
        // as on a real standalone server: local groups hold accounts, never other local groups (seed-lab.ps1 does the same)
        M(FinanceUsers, John); M(FinanceUsers, OldTemp); M(PayrollAccess, John); M(PayrollAccess, OldTemp); M(HrUsers, Sarah); M(Contractors, Contractor1);
        foreach (var a in new[] { Amir, Beth, Chen, Dana, Eli }) { M(LabAdmins, a); M(WellKnown.Administrators, a); }
        M(WellKnown.Administrators, Administrator); M(WellKnown.Administrators, SvcDeploy);
        M(WellKnown.Users, WellKnown.AuthenticatedUsers); M(WellKnown.Users, WellKnown.Interactive);
        foreach (var u in new[] { John, Sarah, OldTemp, Contractor1, SvcDeploy, Amir, Beth, Chen, Dana, Eli }) M(WellKnown.Users, u);

        string F(string sid) => d.Principals.First(p => p.Id == sid).Id;
        void O(string path, string sddl, bool dir = true, ObjAttr attrs = ObjAttr.None, ExecFormat exec = ExecFormat.None, long size = 0, bool saclRead = true, int depth = 1)
        {
            var set = Descriptor.FromSddl(sddl, saclRead);
            d.Sets.TryAdd(set.Hash, set);
            d.Objects.Add(new FsObject
            {
                Path = path, ParentPath = PathUtil.Parent(path), Type = dir ? ObjectType.Directory : ObjectType.File, Attributes = attrs, Exec = exec, Size = size,
                Mtime = ts + path.Length * 97, Ctime = ts + path.Length * 97, Btime = ts - 86400 * 30, SetHash = set.Hash, Depth = depth
            });
        }

        // ancestors and roots
        O(@"C:\", "O:SYG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;0x4;;;BU)(A;CIIO;0x2;;;BU)", attrs: ObjAttr.Ancestor, depth: -1);
        O(@"C:\Users", $"O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", attrs: ObjAttr.Ancestor, depth: -1);
        // As seed-lab.ps1 sets it: SYSTEM and Administrators inherit; Users may open C:\Lab itself, nothing below it.
        const string labRoot = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)";
        const string inh = "";
        O(@"C:\Lab", labRoot, depth: 0);

        // Shared: Everyone Modify, explicit; 200 subfolders inherit it → one R01, affected 200
        var shared = pass == 1 ? "(A;OICI;0x1301bf;;;WD)" : "(A;OICI;0x1301bf;;;" + FinanceUsers + ")";
        O(@"C:\Lab\Shared", $"O:BAG:SYD:AI{shared}{Sys}{inh}");
        var sharedInh = shared.Replace("OICI;", "OICIID;");
        for (var i = 1; i <= 200; i++) O($@"C:\Lab\Shared\team-{i:000}", $"O:BAG:SYD:AI{sharedInh}{Sys}{inh}", depth: 2);

        // Board (Restricted): Authenticated Users can read → R02, Critical. SACL present.
        const string audit = "S:AI(AU;OICISA;0x50116;;;WD)";
        O(@"C:\Lab\Board", $"O:BAG:SYD:AI(A;OICI;0x1200a9;;;AU){Sys}{audit}");
        foreach (var f in new[] { "minutes-2026-q3.pdf", "minutes-2026-q4.pdf", "acquisition-shortlist.xlsx" })
            O($@"C:\Lab\Board\{f}", $"O:BAG:SYD:AI(A;ID;0x1200a9;;;AU){SysFile}", dir: false, size: 48211, depth: 2);

        // Finance: group-based, inherits; Payroll (Restricted) via Payroll-Access, no SACL → R13, R05
        O(@"C:\Lab\Finance", $"O:BAG:SYD:AI(A;OICI;0x1200a9;;;{F(FinanceUsers)}){Sys}{inh}");
        var payrollSacl = pass == 2 ? audit : "";
        O(@"C:\Lab\Finance\Payroll", $"O:BAG:SYD:PAI(A;OICI;0x1301bf;;;{PayrollAccess})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){payrollSacl}", depth: 2);
        O(@"C:\Lab\Finance\Payroll\salaries-2026.xlsx", $"O:BAG:SYD:AI(A;ID;0x1301bf;;;{PayrollAccess}){SysFile}", dir: false, size: 182044, depth: 3);
        // Budget (Confidential): owner John → R09
        O(@"C:\Lab\Finance\Budget", $"O:{John}G:SYD:AI(A;OICIID;0x1200a9;;;{FinanceUsers}){Sys}{audit}", depth: 2);
        O(@"C:\Lab\Finance\Budget\fy27.xlsx", $"O:{John}G:SYD:AI(A;ID;0x1200a9;;;{FinanceUsers}){SysFile}", dir: false, size: 96233, depth: 3);
        // Reports: inheritance disabled, same classification as parent → R10
        O(@"C:\Lab\Finance\Reports", $"O:BAG:SYD:PAI(A;OICI;0x1200a9;;;{FinanceUsers})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", depth: 2);
        // Audit: inheritance disabled, Restricted under an untagged parent → intended boundary (negative control)
        O(@"C:\Lab\Finance\Audit", $"O:BAG:SYD:PAI(A;OICI;0x1200a9;;;{FinanceUsers})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){audit}", depth: 2);

        // HR (Confidential): explicit ACEs for Sarah and Mike (deleted) → R06, R07. SACL present.
        var hrAces = pass == 1 ? $"(A;OICI;0x1301bf;;;{Sarah})(A;OICI;0x1200a9;;;{Mike})" : "";
        O(@"C:\Lab\HR", $"O:BAG:SYD:AI{hrAces}(A;OICI;0x1301bf;;;{HrUsers}){Sys}{audit}");
        O(@"C:\Lab\HR\performance-reviews.docx", $"O:BAG:SYD:AI(A;ID;0x1301bf;;;{HrUsers}){SysFile}", dir: false, size: 77120, depth: 2);
        O(@"C:\Lab\HR\grievances.docx", $"O:BAG:SYD:AI(A;ID;0x1301bf;;;{HrUsers}){SysFile}", dir: false, size: 30518, depth: 2);
        if (pass == 1) d.Streams.Add(new StreamInfo { Path = @"C:\Lab\HR\grievances.docx", Name = "payload.exe", Size = 73216, Exec = ExecFormat.Pe });
        d.Streams.Add(new StreamInfo { Path = @"C:\Lab\HR\performance-reviews.docx", Name = "Zone.Identifier", Size = 26 });

        // Legal: explicit deny for Contractors → R08
        O(@"C:\Lab\Legal", $"O:BAG:SYD:AI(D;OICI;FA;;;{Contractors}){Sys}{inh}");
        // Clean: well-run, group-based (negative control)
        O(@"C:\Lab\Clean", $"O:BAG:SYD:AI(A;OICI;0x1301bf;;;{FinanceUsers}){Sys}{inh}");
        O(@"C:\Lab\Clean\policy.pdf", $"O:BAG:SYD:AI(A;ID;0x1301bf;;;{FinanceUsers}){SysFile}(A;ID;0x1200a9;;;BU)", dir: false, size: 12000, depth: 2);
        // Projects: CREATOR OWNER inherit-only Full Control (negative control: inherit-only ACEs are skipped)
        O(@"C:\Lab\Projects", $"O:BAG:SYD:AI(A;OICIIO;FA;;;CO){Sys}{inh}");

        // Tools\bin on the machine PATH, Users can modify → R03
        O(@"C:\Tools", "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", depth: 0);
        O(@"C:\Tools\bin", $"O:BAG:SYD:AI(A;OICI;0x1301bf;;;BU){Sys}", depth: 1);

        // Users\Public: hidden PE → R19
        // Users\Public\Libraries (only this folder is scanned; the rest of Public is Windows' own) : hidden PE → R19
        O(@"C:\Users\Public", "O:SYG:SYD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;IU)(A;OICI;0x1200a9;;;BU)", attrs: ObjAttr.Ancestor, depth: -1);
        O(@"C:\Users\Public\Libraries", "O:SYG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1301bf;;;IU)(A;OICIID;0x1200a9;;;BU)", depth: 0);
        if (pass == 1) O(@"C:\Users\Public\Libraries\updater.exe", "O:BAG:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1301bf;;;IU)", dir: false, attrs: ObjAttr.Hidden | ObjAttr.System, exec: ExecFormat.Pe, size: 210944, depth: 1);

        // Locked: the scanning account cannot read it (negative control for verification)
        d.Errors.Add(new ScanError { Path = @"C:\Lab\Locked", Operation = "GetNamedSecurityInfo", Code = 5, Message = "Access denied" });

        // Share Shared$: Everyone Full Control → R04
        var shareSet = Descriptor.FromSddl(pass == 1 ? "D:(A;;FA;;;WD)" : $"D:(A;;0x1301bf;;;{FinanceUsers})");
        d.Sets.TryAdd(shareSet.Hash, shareSet);
        d.Shares.Add(new ShareInfo { Protocol = ShareProtocol.Smb, Name = "Shared$", LocalPath = @"C:\Lab\Shared", SetHash = shareSet.Hash });

        d.Scan = new ScanInfo
        {
            Id = $"win-{Host}-{t:yyyyMMddHHmmss}", HostId = d.Host.Id, Roots = new() { @"C:\Lab", @"C:\Tools", @"C:\Users\Public\Libraries" },
            Started = t.AddSeconds(-41), Finished = t, CollectorVersion = WindowsCollector.Version + " (fixture)", RanAs = @"LAB\vera-auditor", Elevated = true,
            Label = pass == 1 ? "Windows lab, pass 1 (fixture)" : "Windows lab, pass 2 after fixes (fixture)"
        };
        if (pass == 2) d.Events.AddRange(Events(d.Host.Id, t));
        d.Scan.Hash = Canonical.SnapshotHash(d);
        d.Reindex();
        return d;
    }

    /// <summary>Security log events (4663, 4670) as Windows renders them, parsed by the real parser. Synthetic: part of the fixture.</summary>
    public static IEnumerable<TimelineEvent> Events(string hostId, DateTimeOffset t)
    {
        string X(int id, DateTimeOffset when, string user, string sid, string obj, string extra) => $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{id}</EventID>
            <TimeCreated SystemTime="{when.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffffffZ}"/><Computer>{Host}</Computer></System>
            <EventData><Data Name="SubjectUserSid">{sid}</Data><Data Name="SubjectUserName">{user}</Data><Data Name="SubjectDomainName">{Host}</Data>
            <Data Name="ObjectName">{obj}</Data><Data Name="ProcessName">C:\Windows\explorer.exe</Data>{extra}</EventData></Event>
            """;
        var xs = new[]
        {
            X(4663, t.AddMinutes(-52), "Sarah", Sarah, @"C:\Lab\HR\grievances.docx", "<Data Name=\"AccessList\">%%4417 %%4418</Data><Data Name=\"AccessMask\">0x6</Data>"),
            X(4670, t.AddMinutes(-47), "Administrator", Administrator, @"C:\Lab\Shared", "<Data Name=\"OldSd\">D:AI(A;OICI;0x1301bf;;;WD)</Data><Data Name=\"NewSd\">D:AI(A;OICI;0x1301bf;;;" + FinanceUsers + ")</Data>"),
            X(4663, t.AddMinutes(-31), "John", John, @"C:\Lab\Finance\Payroll\salaries-2026.xlsx", "<Data Name=\"AccessList\">%%4416</Data><Data Name=\"AccessMask\">0x1</Data>"),
        };
        foreach (var x in xs) if (Timeline.WindowsEventXml.Parse(hostId, x) is { } e) yield return e;
    }

    public static IEnumerable<ClassificationTag> Tags(DateTimeOffset at) => new[]
    {
        (@"C:\Lab\Shared", Classification.Internal), (@"C:\Lab\Board", Classification.Restricted), (@"C:\Lab\Finance\Payroll", Classification.Restricted),
        (@"C:\Lab\Finance\Budget", Classification.Confidential), (@"C:\Lab\Finance\Audit", Classification.Restricted), (@"C:\Lab\HR", Classification.Confidential),
        (@"C:\Lab\Clean", Classification.Internal)
    }.Select(x => new ClassificationTag { HostId = "win-7f3a19c2d4e1", Path = x.Item1, Level = x.Item2, SetBy = "lab", SetOn = at });
}
