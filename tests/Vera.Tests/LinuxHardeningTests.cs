using Vera.Collect.Linux;
using Vera.Core;

namespace Vera.Tests;

/// <summary>Things a user can put in their own home folder must not hang, mislead or redirect a root scan.</summary>
public static class LinuxHardeningTests
{
    private static string Fixture()
    {
        if (!OperatingSystem.IsLinux()) throw new SkipException("Linux only");
        var root = Path.Combine(Path.GetTempPath(), "vera-harden-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(Path.Combine(root, "etc"));
        File.WriteAllText(Path.Combine(root, "etc/passwd"),
            "fifo:x:4242:4242::/home/fifo:/bin/bash\nlinky:x:4243:4243::/home/linky:/bin/bash\ngood:x:4244:4244::/home/good:/bin/bash\n");
        File.WriteAllText(Path.Combine(root, "etc/group"), "fifo:x:4242:\nlinky:x:4243:\ngood:x:4244:\n");
        foreach (var u in new[] { "fifo", "linky", "good" }) Directory.CreateDirectory(Path.Combine(root, "home", u, ".ssh"));
        Sh.Run($"mkfifo '{root}/home/fifo/.ssh/authorized_keys'");
        File.WriteAllText(Path.Combine(root, "secret.txt"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl planted\n");
        File.CreateSymbolicLink(Path.Combine(root, "home/linky/.ssh/authorized_keys"), Path.Combine(root, "secret.txt"));
        File.WriteAllText(Path.Combine(root, "home/good/.ssh/authorized_keys"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl good@host\n");
        return root;
    }

    [Test]
    public static void A_pipe_or_a_link_named_authorized_keys_neither_hangs_nor_is_followed()
    {
        var root = Fixture();
        try
        {
            var run = Task.Run(() => new LinuxCollector(new LinuxCollectOptions
            {
                Roots = new() { Path.Combine(root, "home") }, Include = new(), CollectTimeline = false, EtcRoot = root
            }).Collect());
            Assert.True(run.Wait(TimeSpan.FromSeconds(30)), "the scan finished: a named pipe must not block it");
            var d = run.Result;
            Assert.Equal(1, d.SshKeys.Count, "only the real file is read");
            Assert.Equal("uid:4244", d.SshKeys[0].AccountId);
            Assert.True(d.Errors.Any(e => e.Path == "/home/fifo/.ssh/authorized_keys" && e.Message.Contains("Not a regular file")), "pipe reported");
            Assert.True(d.Errors.Any(e => e.Path == "/home/linky/.ssh/authorized_keys" && e.Message.Contains("not followed")), "link reported, not followed");
        }
        finally { Directory.Delete(root, true); }
    }

    [Test]
    public static void Open_flags_match_this_processor()
    {
        if (!OperatingSystem.IsLinux()) throw new SkipException("Linux only");
        var arm = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture is System.Runtime.InteropServices.Architecture.Arm64;
        Assert.Equal(arm ? 0x8000 : 0x20000, Native.O_NOFOLLOW);
    }
}

public static class LinuxMountRuleTests
{
    [Test]
    public static void Separate_disks_are_scanned_and_network_snap_container_and_pseudo_mounts_are_not()
    {
        var temps = new[] { "/tmp", "/var/tmp", "/dev/shm" };
        foreach (var (path, fs) in new[] { ("/home", "ext4"), ("/srv", "xfs"), ("/data", "zfs"), ("/boot/efi", "vfat"), ("/home", "btrfs") })
            Assert.True(LinuxCollector.ShouldEnter(path, fs, temps), $"{path} on {fs} is a local disk: scanned");
        Assert.True(LinuxCollector.ShouldEnter("/home", null, temps), "a btrfs subvolume without a mount entry: scanned");
        Assert.True(LinuxCollector.ShouldEnter("/tmp", "tmpfs", temps), "/tmp on tmpfs: scanned");
        foreach (var (path, fs) in new[] { ("/mnt/share", "nfs4"), ("/mnt/win", "cifs"), ("/snap/core22/1", "squashfs"), ("/var/lib/docker/overlay2/x/merged", "overlay"),
                                           ("/run", "tmpfs"), ("/var/lib/nfs/rpc_pipefs", "rpc_pipefs"), ("/home/u/remote", "fuse.sshfs") })
            Assert.False(LinuxCollector.ShouldEnter(path, fs, temps), $"{path} on {fs}: recorded, not entered");
    }
}
