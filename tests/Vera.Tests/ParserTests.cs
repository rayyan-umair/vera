using System.Diagnostics;
using System.Text;
using Vera.Collect.Linux;
using Vera.Core;
using Vera.Timeline;

namespace Vera.Tests;

public static class Sh
{
    public static (int code, string output) Run(string cmd)
    {
        var p = Process.Start(new ProcessStartInfo("/bin/bash", new[] { "-c", cmd }) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        var o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, o);
    }
}

public static class LinuxParserTests
{
    [Test("linux-root")]
    public static void Acl_xattr_matches_getfacl()
    {
        var dir = Directory.CreateTempSubdirectory("vera-acl-").FullName;
        try
        {
            var f = Path.Combine(dir, "f");
            File.WriteAllText(f, "x");
            Sh.Run($"setfacl -m u:nobody:rw,g:users:r-x,m::r-x '{f}'");
            var x = Native.GetXattr(Encoding.UTF8.GetBytes(f), "system.posix_acl_access", out _)!;
            var mine = Parsers.AclText(Parsers.ParseAcl(x, false), id => id switch { "uid:65534" => "nobody", "gid:100" => "users", _ => id });
            var theirs = string.Join("\n", Sh.Run($"getfacl -c -E '{f}' 2>/dev/null").output.Split('\n', StringSplitOptions.RemoveEmptyEntries));
            Assert.Equal(theirs.Trim(), mine.Trim(), "ACL text");
        }
        finally { Directory.Delete(dir, true); }
    }

    [Test("linux-root")]
    public static void Capabilities_match_getcap()
    {
        var dir = Directory.CreateTempSubdirectory("vera-cap-").FullName;
        try
        {
            var f = Path.Combine(dir, "bin");
            File.Copy("/usr/bin/true", f);
            foreach (var caps in new[] { "cap_net_raw+ep", "cap_setuid,cap_dac_override+eip", "cap_sys_admin+p" })
            {
                Sh.Run($"setcap {caps} '{f}'");
                var mine = Parsers.ParseCaps(Native.GetXattr(Encoding.UTF8.GetBytes(f), "security.capability", out _)!);
                var theirs = Sh.Run($"getcap '{f}'").output.Trim().Split(' ', 2)[1];
                Assert.Equal(theirs, mine, caps);
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Test]
    public static void Authorized_keys_fingerprint_matches_ssh_keygen()
    {
        if (OperatingSystem.IsWindows()) throw new SkipException("compares with ssh-keygen through bash");
        const string key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHZlcmEtbGFiLW9sZHRlbXAta2V5LWZvci1kZW1vLTAx oldtemp@laptop";
        var parsed = Parsers.ParseAuthorizedKeys($"# comment\nfrom=\"10.0.0.0/8\",no-pty {key}\n{key}\n");
        Assert.Equal(2, parsed.Count);
        Assert.Equal("from=\"10.0.0.0/8\",no-pty", parsed[0].Options);
        Assert.Equal("oldtemp@laptop", parsed[1].Comment);
        var (code, outp) = Sh.Run($"echo '{key}' | ssh-keygen -lf - 2>/dev/null");
        if (code != 0) throw new SkipException("ssh-keygen not installed");
        Assert.Equal(outp.Split(' ')[1], parsed[0].Fingerprint, "SHA256 fingerprint");
    }

    [Test]
    public static void Sudoers_rules_aliases_tags_and_defaults()
    {
        var p = new Parsers.SudoParse();
        Parsers.ParseSudoers("/etc/sudoers", """
            Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/opt/tools/bin"
            User_Alias OPS = amir, beth
            Cmnd_Alias EDIT = /usr/bin/vim, /usr/bin/nano
            root ALL=(ALL:ALL) ALL
            %sudo ALL=(ALL:ALL) ALL   # admins
            OPS ALL=(root) NOPASSWD: EDIT
            contractor1 ALL=(root) NOPASSWD: /usr/bin/vim, \
                /usr/bin/less
            @includedir /etc/sudoers.d
            """, p, w => new() { "id:" + w });
        Assert.Equal("/opt/tools/bin", p.SecurePath.Last());
        Assert.Equal(1, p.IncludeDirs.Count);
        var ops = p.Rules.Where(r => r.Who is "amir" or "beth").ToList();
        Assert.Equal(2, ops.Count);
        Assert.True(ops.All(r => r.NoPasswd && r.Commands.SequenceEqual(new[] { "/usr/bin/vim", "/usr/bin/nano" })), "aliases expand");
        var c = p.Rules.Single(r => r.Who == "contractor1");
        Assert.Equal(7, c.Line);
        Assert.Equal(2, c.Commands.Count);
        Assert.True(p.Rules.Single(r => r.Who == "%sudo").AllCommands);
    }

    [Test]
    public static void Mountinfo_smb_exports_and_audit_rules()
    {
        var m = Parsers.ParseMountInfo("22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n30 22 0:25 / /dev/shm rw,nosuid,nodev shared:2 - tmpfs tmpfs rw\n31 22 0:26 / /mnt/My\\040Disk rw - ext4 /dev/sdb1 rw\n");
        Assert.Equal(3, m.Count);
        Assert.True(m[1].Has("nosuid") && !m[1].Has("noexec"));
        Assert.Equal("/mnt/My Disk", m[2].Mountpoint);
        var smb = Parsers.ParseSmbConf("[global]\nmap to guest = Bad User\n[shared]\npath = /srv/shared\nguest ok = yes\nwritable = yes\n[ro]\npath=/srv/ro\npublic = yes\n");
        Assert.True(smb[0].GuestOk && smb[0].Writable);
        Assert.True(smb[1].GuestOk && !smb[1].Writable, "read only by default");
        var ex = Parsers.ParseExports("/srv/exports *(rw,no_root_squash,sync)\n/srv/ro 10.0.0.0/8(ro)\n");
        Assert.True(ex[0].ReadWriteToAny && ex[0].NoRootSquash);
        Assert.False(ex[1].ReadWriteToAny);
        var w = Parsers.ParseAuditRules("-w /srv/hr -p wa -k vera-hr\n-a always,exit -F dir=/srv/finance -F perm=wa -k fin\n");
        Assert.Equal(2, w.Count);
        Assert.Equal("/srv/finance", w[1].Path);
        Assert.Equal(40L * 1024 * 1024, Parsers.AuditCapacity("max_log_file = 8\nnum_logs = 5\n"));
        Assert.Equal("volatile", Parsers.JournalStorage("[Journal]\nStorage=volatile\n"));
    }

    [Test]
    public static void Shadow_distinguishes_locked_from_never_set()
    {
        var s = Parsers.ParseShadow("a:!:1:0:99999:7:::\nb:!$y$j9T$abc:1:0:99999:7:::\nc:$y$x:1:0:99999:7::100:\nd:*:1::::::\n", 20000);
        Assert.False(s["a"].Locked); Assert.True(s["a"].NoPassword);
        Assert.True(s["b"].Locked);
        Assert.True(s["c"].Expired);
        Assert.False(s["d"].Locked);
    }

    [Test]
    public static void Names_that_are_not_utf8_are_escaped()
    {
        var n = Parsers.DecodeName(new byte[] { (byte)'a', 0xFF, (byte)'b', 0xC3, 0xA9 }, out var ok);
        Assert.False(ok);
        Assert.Equal("a\\xffbé", n);
        Assert.True(PathUtil.IsOddName("...") && PathUtil.IsOddName(" ") && PathUtil.IsOddName("a\u0007") && !PathUtil.IsOddName(".bashrc"));
        Assert.Equal("/opt/tools/bin|/usr/x", string.Join("|", Parsers.PathAssignments("export PATH=\"$PATH:/opt/tools/bin\"\nPATH=/usr/x:$HOME/bin\n")));
    }
}

public static class TimelineParserTests
{
    [Test]
    public static void Audit_log_groups_records_and_names_the_actor()
    {
        var lines = new[]
        {
            "type=SYSCALL msg=audit(1797024836.498:4): arch=c000003e syscall=268 success=yes exit=0 items=1 ppid=1 pid=2 auid=4294967295 uid=1002 gid=0 comm=\"chmod\" exe=\"/usr/bin/chmod\" key=\"vera-hr\"\u001dARCH=x86_64",
            "type=CWD msg=audit(1797024836.498:4): cwd=\"/home/sarah\"",
            "type=PATH msg=audit(1797024836.498:4): item=0 name=\"/srv/hr/grievances.docx\" inode=1 nametype=NORMAL",
            "type=PROCTITLE msg=audit(1797024836.498:4): proctitle=63686D6F64",
            "type=USER_CMD msg=audit(1797024900.100:9): pid=3 uid=1005 auid=1005 ses=2 msg='cwd=\"/home/contractor1\" cmd=2F7573722F62696E2F76696D exe=\"/usr/bin/sudo\" terminal=pts/0 res=success'",
        };
        var ev = AuditLogParser.Parse("h", lines, u => u switch { "1002" => "sarah", "1005" => "contractor1", _ => null });
        Assert.Equal(2, ev.Count);
        Assert.Equal("permissions changed", ev[0].EventType);
        Assert.Equal("/srv/hr/grievances.docx", ev[0].Path);
        Assert.Equal("sarah", ev[0].Account);
        Assert.Contains("vera-hr", ev[0].Detail);
        Assert.Equal("sudo", ev[1].EventType);
    }

    [Test]
    public static void Auth_log_journal_and_wtmp()
    {
        var auth = AuthLogParser.Parse("h", new[]
        {
            "Dec 10 14:22:01 lab sudo:     john : TTY=pts/0 ; PWD=/home/john ; USER=root ; COMMAND=/usr/bin/vim /etc/hosts",
            "2026-12-10T14:25:07.123456+00:00 lab sshd[811]: Accepted publickey for oldtemp from 10.0.0.5 port 50022 ssh2: ED25519 SHA256:abc",
            "Dec 10 14:30:00 lab sshd[812]: Failed password for invalid user admin from 203.0.113.9 port 4444 ssh2",
        }, new DateTimeOffset(2026, 12, 11, 0, 0, 0, TimeSpan.Zero), TimeZoneInfo.Utc);
        Assert.Equal(3, auth.Count);
        Assert.Equal("ssh login", auth[1].EventType);
        Assert.Contains("oldtemp", auth[1].Detail);
        var j = JournalParser.Parse("h", new[] { "{\"__REALTIME_TIMESTAMP\":\"1797024836000000\",\"SYSLOG_IDENTIFIER\":\"sudo\",\"MESSAGE\":\"contractor1 : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/vim\"}" });
        Assert.Equal(1, j.Count);
        var w = WtmpParser.Parse("h", WtmpParser.Record(7, "pts/0", "john", "10.0.0.7", 1797024836).Concat(WtmpParser.Record(8, "pts/0", "", "", 1797025836)).ToArray());
        Assert.Equal(1, w.Count);
        Assert.Contains("john logged in on pts/0 from 10.0.0.7", w[0].Detail);
    }

    [Test]
    public static void Windows_event_xml()
    {
        var e = Vera.Lab.WindowsLab.Events("h", DateTimeOffset.UtcNow).ToList();
        Assert.Equal(3, e.Count);
        Assert.Contains("WriteData, AppendData", e[0].Detail);
        Assert.Equal("permissions changed", e[1].EventType);
    }
}
