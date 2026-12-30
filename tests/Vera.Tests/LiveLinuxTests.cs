using System.Text;
using Vera.Collect.Linux;
using Vera.Core;
using Vera.Engine;
using Vera.Engine.Access;
using Vera.Engine.Rules;

namespace Vera.Tests;

/// <summary>
/// The Linux kernel as the test oracle. Random trees of modes, owners, POSIX ACLs, masks and sticky bits are built on disk,
/// collected by the real collector, evaluated by the engine, and compared with access(2) run as real accounts.
/// </summary>
public static class KernelOracleTests
{
    private static readonly string[] Users = { "vt_u1", "vt_u2", "vt_u3", "vt_u4" };
    private static readonly string[] Groups = { "vt_g1", "vt_g2", "vt_g3" };

    private static void EnsureAccounts()
    {
        foreach (var g in Groups) Sh.Run($"getent group {g} >/dev/null || groupadd {g}");
        foreach (var u in Users) Sh.Run($"id {u} >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin {u}");
        Sh.Run("usermod -G vt_g1 vt_u1; usermod -G vt_g1,vt_g2 vt_u2; usermod -G vt_g3 vt_u3; usermod -G '' vt_u4");
    }

    private const string Oracle = """
        import os, sys
        for line in open(sys.argv[1], encoding='utf-8', errors='surrogateescape'):
            p, kind = line.rstrip('\n').rsplit('\t', 1)
            r = os.access(p, os.R_OK); x = os.access(p, os.X_OK)
            w = os.access(p, os.W_OK | os.X_OK) if kind == 'd' else os.access(p, os.W_OK)
            print(f"{int(r)}{int(w)}{int(x)}")
        """;

    [Test("linux-root")]
    public static void Engine_agrees_with_the_kernel_on_random_acls()
    {
        EnsureAccounts();
        var rnd = new Random(20261211);
        var root = Directory.CreateTempSubdirectory("vera-oracle-").FullName;
        Sh.Run($"chmod 755 '{root}'");
        var script = Path.Combine(root, "oracle.py");
        File.WriteAllText(script, Oracle);
        Sh.Run($"chmod 644 '{script}'");
        long checks = 0, mismatches = 0;
        var examples = new List<string>();
        try
        {
            for (var round = 0; round < 18; round++)
            {
                var tree = Path.Combine(root, $"r{round}");
                var cmds = new StringBuilder($"mkdir -p '{tree}' && chmod 755 '{tree}'\n");
                var owners = Users.Append("root").ToArray();
                var groups = Groups.Append("root").ToArray();
                string Mode(bool dir) => (dir && rnd.Next(5) == 0 ? "1" : "0") + string.Concat(Enumerable.Range(0, 3).Select(_ => rnd.Next(8)));
                string Acl()
                {
                    if (rnd.Next(2) == 0) return "";
                    var parts = new List<string>();
                    for (var i = 0; i < rnd.Next(1, 4); i++) parts.Add(rnd.Next(2) == 0 ? $"u:{Users[rnd.Next(Users.Length)]}:{Rwx()}" : $"g:{Groups[rnd.Next(Groups.Length)]}:{Rwx()}");
                    if (rnd.Next(2) == 0) parts.Add($"m::{Rwx()}");
                    return string.Join(",", parts);
                }
                string Rwx() => $"{(rnd.Next(2) == 0 ? 'r' : '-')}{(rnd.Next(2) == 0 ? 'w' : '-')}{(rnd.Next(2) == 0 ? 'x' : '-')}";
                void Node(string path, bool dir, int depth)
                {
                    cmds.Append(dir ? $"mkdir '{path}'\n" : $"echo x > '{path}'\n");
                    cmds.Append($"chown {owners[rnd.Next(owners.Length)]}:{groups[rnd.Next(groups.Length)]} '{path}'\n");
                    cmds.Append($"chmod {Mode(dir)} '{path}'\n");
                    var acl = Acl();
                    if (acl.Length > 0) cmds.Append($"setfacl -n -m {acl} '{path}' 2>/dev/null || setfacl -m {acl} '{path}'\n");
                    if (dir && depth < 3)
                        for (var i = 0; i < rnd.Next(2, 5); i++) Node(Path.Combine(path, $"{(i % 2 == 0 ? "d" : "f")}{i}"), i % 2 == 0, depth + 1);
                }
                for (var i = 0; i < 6; i++) Node(Path.Combine(tree, $"n{i}"), true, 1);
                File.WriteAllText(Path.Combine(root, "build.sh"), cmds.ToString());
                var (bc, bo) = Sh.Run($"bash '{Path.Combine(root, "build.sh")}'");
                if (bc != 0) throw new Exception("tree build failed: " + bo);

                var d = new LinuxCollector(new LinuxCollectOptions { Roots = new() { tree }, Include = new(), CollectTimeline = false }).Collect();
                var objs = d.Objects.Where(o => !o.IsAncestor && o.Path != tree).ToList();
                var list = Path.Combine(root, "paths.txt");
                File.WriteAllLines(list, objs.Select(o => $"{o.Path}\t{(o.IsDir ? "d" : "f")}"));
                Sh.Run($"chmod 644 '{list}'");
                foreach (var u in Users)
                {
                    var (code, outp) = Sh.Run($"runuser -u {u} -- /usr/bin/python3 '{script}' '{list}'");
                    if (code != 0) throw new Exception("oracle failed: " + outp);
                    var lines = outp.Split('\n', StringSplitOptions.RemoveEmptyEntries);
                    var acct = d.PrincipalByName(u)!.Id;
                    for (var i = 0; i < objs.Count; i++)
                    {
                        var r = PosixAccess.Evaluate(d, acct, objs[i].Path);
                        var mine = $"{(r.Allowed(Right.Read) ? 1 : 0)}{(r.Allowed(Right.Write) ? 1 : 0)}{(r.Allowed(Right.Execute) ? 1 : 0)}";
                        checks += 3;
                        for (var k = 0; k < 3; k++)
                            if (mine[k] != lines[i][k])
                            {
                                mismatches++;
                                if (examples.Count < 12) examples.Add($"{u} {objs[i].Path} {"RWX"[k]}: engine {mine[k]} kernel {lines[i][k]} ({r.Rights[(Right)(k == 0 ? 0 : k == 1 ? 1 : 2)].Reason})");
                            }
                    }
                }
            }
            Console.WriteLine($"      {checks:N0} checks against the kernel, {mismatches} disagreements");
            foreach (var e in examples) Console.WriteLine("      " + e);
            Assert.Equal(0L, mismatches, "disagreements with the kernel");
            Assert.True(checks >= 10_000, $"at least 10,000 checks (ran {checks})");
        }
        finally { if (Environment.GetEnvironmentVariable("VERA_KEEP_ORACLE") is null) Sh.Run($"rm -rf '{root}'"); }
    }
}

/// <summary>The Linux lab from lab/linux/seed-lab.sh, scanned live: every seeded problem, every negative control.</summary>
public static class LinuxLabTests
{
    // Only where the lab seeds something. Whole /opt and /usr/local hold millions of files on a GitHub runner
    // (tool caches, the Android SDK), which made each of these scans take minutes there.
    private static readonly string[] Roots = { "/srv", "/home", "/opt/tools", "/usr/local/bin", "/etc", "/tmp", "/root" };

    // The home folder of whoever ran the tests (sudo sets SUDO_USER) holds the clone, build output and package caches:
    // the lab seeds nothing there, so it is left out, like the CI runner's and the build VM's.
    private static readonly string? Invoker = Environment.GetEnvironmentVariable("SUDO_USER") is { Length: > 0 } u && u != "root" ? "/home/" + u : null;

    private static ScanData Collect()
    {
        var exclude = new List<string> { "/home/claude/**", "/home/runner/**", "/tmp/vera-oracle-*/**", "/tmp/vera-oracle-*", "/tmp/vera-tests-*/**", "/tmp/vera-tests-*" };
        if (Invoker is not null) { exclude.Add(Invoker); exclude.Add(Invoker + "/**"); }
        return new LinuxCollector(new LinuxCollectOptions { Roots = Roots.ToList(), Include = new() { "/dev/shm" }, CollectTimeline = false, Exclude = exclude }).Collect();
    }

    private static RuleEngine.Result Analyze(ScanData d)
    {
        var tags = File.ReadAllLines("/srv/vera-lab-classification.csv").Skip(1).Select(l => l.Split(','))
            .Select(f => new ClassificationTag { HostId = d.Host.Id, Path = f[1], Level = Enum.Parse<Classification>(f[2]), SetOn = DateTimeOffset.UtcNow });
        var ctx = new RuleContext
        {
            D = d, Cls = new ClassificationResolver(tags, d.Host.Id, Platform.Linux), Cfg = RulesConfig.Load(WindowsLabRuleTests.Root("config/rules.json")),
            Baseline = Baseline.Load(WindowsLabRuleTests.Root("config/baseline.linux.json"), WindowsLabRuleTests.Root("lab/linux/baseline.build-vm.json"),
                // on GitHub's runner, its image's own setup is known and accepted, as an organisation would baseline a build server
                Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true" ? WindowsLabRuleTests.Root("lab/linux/baseline.github-runner.json") : null)
        };
        return RuleEngine.Run(ctx);
    }

    [Test("lab")]
    public static void Every_seeded_problem_yields_exactly_its_finding()
    {
        var d = Collect();
        var r = Analyze(d);
        Assert.Equal(0, r.Failures.Count, string.Join("; ", r.Failures.Select(f => f.Key + " " + f.Value)));
        var got = r.Observations.Select(o => $"{o.RuleId} {(o.TargetType == TargetType.Account ? d.NameOf(o.TargetKey) : o.TargetType == TargetType.Host ? "host" : o.TargetKey)}").ToList();
        var mike = r.Observations.Single(o => o.RuleId == "R07" && o.TargetKey == "/srv/hr").PrincipalId!;
        Assert.SetEqual(new[]
        {
            "R01 /srv/shared", "R01 /opt/tools/bin", "R02 /srv/board", "R03 /opt/tools/bin", "R04 samba:shared", "R04 nfs:/srv/exports",
            "R05 /srv/finance/payroll", "R05 /srv/finance/audit", "R05 /srv/board", "R06 /srv/hr", "R07 /srv/hr", "R09 /srv/finance/budget", "R10 /srv/finance/reports",
            "R11 host", "R12 oldtemp", "R13 /srv/finance/payroll", "R14 host", "R15 /usr/local/bin/backup-helper", "R16 /usr/local/bin/py3",
            "R17 /etc/sudoers.d/50-contractors:1", "R18 root", "R19 /tmp/.cache-x/...", "R19 /dev/shm/.k", "R20 host", "R21 /etc/vera-test.conf", "R23 /home/sarah"
        }, got.Select(g => g.Replace(" " + mike, "")),
            "Linux lab findings" + (got.Contains("R01 /srv/shared") ? "" : " (the lab looks fixed: run-demo.sh and fix-lab.sh apply fixes; run sudo bash lab/linux/seed-lab.sh first)"));
        Assert.Equal(200, r.Observations.Single(o => o.RuleId == "R01" && o.TargetKey == "/srv/shared").AffectedCount);
        Assert.True(r.Observations.Single(o => o.RuleId == "R01" && o.TargetKey == "/srv/shared").NetworkExposed, "Samba guest share → +1");
    }

    [Test("lab")]
    public static void Negative_controls_stay_quiet()
    {
        var r = Analyze(Collect());
        foreach (var p in new[] { "/srv/clean", "/usr/bin/passwd", "/usr/bin/sudo" })
            Assert.False(r.Observations.Any(o => o.TargetKey.StartsWith(p)), $"{p} must produce no finding");
        Assert.False(r.Observations.Any(o => o.TargetKey == "/tmp" && o.RuleId == "R01"), "/tmp is 1777: not R01");
        Assert.False(r.Observations.Any(o => o.TargetKey == "/srv/finance/audit" && o.RuleId == "R10"), "intended boundary");
    }

    [Test("lab")]
    public static void Discovery_matches_its_shell_equivalent()
    {
        var d = Collect();
        var lib = DiscoveryEngine.LoadLibrary(WindowsLabRuleTests.Root("config/discovery-queries.json"));
        var eng = new DiscoveryEngine(d, new ClassificationResolver(Array.Empty<ClassificationTag>(), d.Host.Id, Platform.Linux), new RulesConfig());
        var roots = string.Join(" ", Roots.Append("/dev/shm"));
        var checks = new (string id, string cmd)[]
        {
            ("setuid", $"find {roots} -xdev -path /home/claude -prune -o -path /home/runner -prune -o -path '/tmp/vera-oracle-*' -prune -o -path '/tmp/vera-tests-*' -prune -o{(Invoker is null ? "" : $" -path {Invoker} -prune -o")} -type f -perm /6000 -print"),
            ("world-writable", $"find {roots} -xdev -path /home/claude -prune -o -path /home/runner -prune -o -path '/tmp/vera-oracle-*' -prune -o -path '/tmp/vera-tests-*' -prune -o{(Invoker is null ? "" : $" -path {Invoker} -prune -o")} \\( -type f -perm -0002 -o -type d -perm -0003 ! -perm -1000 \\) -print"),
            ("unowned", $"find {roots} -xdev -path /home/claude -prune -o -path /home/runner -prune -o -path '/tmp/vera-oracle-*' -prune -o -path '/tmp/vera-tests-*' -prune -o{(Invoker is null ? "" : $" -path {Invoker} -prune -o")} \\( -nouser -o -nogroup \\) -print"),
            ("capabilities", $"getcap -r {roots} 2>/dev/null | grep -Ev '^/home/(claude|runner{(Invoker is null ? "" : "|" + Invoker[6..])})/' | cut -d' ' -f1"),
            ("hidden-in-temp", "find /tmp /var/tmp /dev/shm /srv -mindepth 1 -name '.*' 2>/dev/null"),
        };
        foreach (var (id, cmd) in checks)
        {
            var mine = eng.Run(lib.Single(q => q.Id == id)).Rows.Select(r => r.Path).ToHashSet();
            var theirs = Sh.Run(cmd).output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Where(l => l.StartsWith('/')).ToHashSet();
            if (id == "hidden-in-temp") theirs = theirs.Where(p => !p.StartsWith("/var/tmp") || d.Get(p) is not null).ToHashSet();
            Assert.SetEqual(theirs, mine, $"{id} vs `{cmd}`");
        }
    }

    [Test("lab")]
    public static void A_non_root_scan_cannot_verify_what_it_could_not_read()
    {
        var copy = Path.Combine("/tmp", $"vera-tests-{Guid.NewGuid():N}");
        try
        {
            Sh.Run($"cp -r '{AppContext.BaseDirectory}' '{copy}' && chmod -R a+rX '{copy}'");
            var bin = Path.Combine(copy, "Vera.Tests.dll");
            var outp = Path.Combine(copy, "out.json");
            Sh.Run($"chmod 777 '{copy}'");
            // collect as sarah through a tiny helper mode of this test binary
            var (code, o) = Sh.Run($"runuser -u sarah -- dotnet '{bin}' --collect-as-user '{outp}' 2>&1");
            if (code != 0 && !File.Exists(outp)) throw new SkipException("could not run as sarah: " + o.Split('\n').FirstOrDefault());
            Assert.True(File.Exists(outp), o);
            var d = Json.Read<ScanData>(File.ReadAllText(outp));
            d.Reindex();
            Assert.False(d.Scan.Elevated);
            Assert.True(d.IsErrorAt("/srv/finance/payroll"), "payroll unreadable to sarah");
            var reg = new FindingRegister();
            var f = new Finding { Id = "F-1", Fingerprint = "x", HostId = d.Host.Id, RuleId = "R13", TargetType = TargetType.Object, TargetKey = "/srv/finance/payroll", Status = FindingStatus.Remediated };
            Assert.True(FindingRegister.WhyNotVerifiable(d, f, new RuleEngine.Result()) is not null, "must not verify");
        }
        finally { Sh.Run($"rm -rf '{copy}'"); }   // also when skipped or failed: the copy is world-writable
    }
}
