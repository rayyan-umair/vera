using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace Vera.Collect.Linux;

/// <summary>Direct libc calls. Paths are passed as raw bytes so non-UTF-8 file names survive.</summary>
public static unsafe partial class Native
{
    public const int AT_FDCWD = -100, AT_SYMLINK_NOFOLLOW = 0x100, AT_STATX_DONT_SYNC = 0x4000;
    public const uint STATX_BASIC_STATS = 0x7ff, STATX_BTIME = 0x800;
    public const ulong STATX_ATTR_IMMUTABLE = 0x10, STATX_ATTR_APPEND = 0x20;
    public const int O_RDONLY = 0, O_NONBLOCK = 0x800, O_CLOEXEC = 0x80000, O_NOATIME = 0x40000;
    /// <summary>0x20000 on x86-64, 0x8000 on ARM64 (the generic Linux value): the flag that stops open() following a link.</summary>
    public static readonly int O_NOFOLLOW = RuntimeInformation.ProcessArchitecture is Architecture.Arm64 or Architecture.Arm ? 0x8000 : 0x20000;
    public const int EACCES = 13, EPERM = 1, ENODATA = 61, ENOTSUP = 95, ENOENT = 2, ELOOP = 40;
    public const ushort S_IFMT = 0xF000, S_IFDIR = 0x4000, S_IFREG = 0x8000, S_IFLNK = 0xA000;

    [DllImport("libc", SetLastError = true)] private static extern int statx(int dirfd, byte* path, int flags, uint mask, byte* buf);
    [DllImport("libc", SetLastError = true)] private static extern nint opendir(byte* name);
    [DllImport("libc", SetLastError = true)] private static extern byte* readdir64(nint dir);
    [DllImport("libc", SetLastError = true)] private static extern int closedir(nint dir);
    [DllImport("libc", SetLastError = true)] private static extern nint lgetxattr(byte* path, byte* name, byte* value, nint size);
    [DllImport("libc", SetLastError = true)] private static extern nint llistxattr(byte* path, byte* list, nint size);
    [DllImport("libc", SetLastError = true)] private static extern int open(byte* path, int flags);
    [DllImport("libc", SetLastError = true)] private static extern nint read(int fd, byte* buf, nint count);
    [DllImport("libc", SetLastError = true)] private static extern int close(int fd);
    [DllImport("libc", SetLastError = true)] private static extern nint readlink(byte* path, byte* buf, nint size);
    [DllImport("libc")] public static extern uint geteuid();
    [DllImport("libc")] public static extern uint umask(uint mask);
    [DllImport("libc")] private static extern void setpwent();
    [DllImport("libc")] private static extern nint getpwent();
    [DllImport("libc")] private static extern void endpwent();
    [DllImport("libc")] private static extern void setgrent();
    [DllImport("libc")] private static extern nint getgrent();
    [DllImport("libc")] private static extern void endgrent();

    public readonly record struct Stat(ushort Mode, uint Uid, uint Gid, long Size, long Mtime, long Ctime, long? Btime, ulong Attributes, ulong AttributesMask, ulong Dev)
    {
        public bool IsDir => (Mode & S_IFMT) == S_IFDIR;
        public bool IsReg => (Mode & S_IFMT) == S_IFREG;
        public bool IsLnk => (Mode & S_IFMT) == S_IFLNK;
        public int Perm => Mode & 0xFFF;
    }

    private static byte[] Z(byte[] s) { var b = new byte[s.Length + 1]; s.CopyTo(b, 0); return b; }

    // One reusable null-terminated path buffer per thread: the walk makes several calls per object on the same path.
    [ThreadStatic] private static byte[]? _zbuf;
    [ThreadStatic] private static byte[]? _zsrc;
    private static byte[] Zc(byte[] s)
    {
        if (ReferenceEquals(_zsrc, s) && _zbuf is not null) return _zbuf;
        if (_zbuf is null || _zbuf.Length < s.Length + 1) _zbuf = new byte[Math.Max(4096, s.Length + 1)];
        s.CopyTo(_zbuf, 0); _zbuf[s.Length] = 0; _zsrc = s;
        return _zbuf;
    }

    public static int Statx(byte[] path, out Stat st)
    {
        var buf = stackalloc byte[256];
        var p = Zc(path);
        fixed (byte* pp = p)
        {
            var r = statx(AT_FDCWD, pp, AT_SYMLINK_NOFOLLOW | AT_STATX_DONT_SYNC, STATX_BASIC_STATS | STATX_BTIME, buf);
            if (r != 0) { st = default; return Marshal.GetLastPInvokeError(); }
        }
        var s = new ReadOnlySpan<byte>(buf, 256);
        var mask = BinaryPrimitives.ReadUInt32LittleEndian(s);
        long? btime = (mask & STATX_BTIME) != 0 ? BinaryPrimitives.ReadInt64LittleEndian(s[80..]) : null;
        var devMajor = BinaryPrimitives.ReadUInt32LittleEndian(s[136..]);
        var devMinor = BinaryPrimitives.ReadUInt32LittleEndian(s[140..]);
        st = new Stat(
            Mode: BinaryPrimitives.ReadUInt16LittleEndian(s[28..]),
            Uid: BinaryPrimitives.ReadUInt32LittleEndian(s[20..]),
            Gid: BinaryPrimitives.ReadUInt32LittleEndian(s[24..]),
            Size: (long)BinaryPrimitives.ReadUInt64LittleEndian(s[40..]),
            Mtime: BinaryPrimitives.ReadInt64LittleEndian(s[112..]),
            Ctime: BinaryPrimitives.ReadInt64LittleEndian(s[96..]),
            Btime: btime,
            Attributes: BinaryPrimitives.ReadUInt64LittleEndian(s[8..]),
            AttributesMask: BinaryPrimitives.ReadUInt64LittleEndian(s[56..]),
            Dev: ((ulong)devMajor << 32) | devMinor);
        return 0;
    }

    /// <summary>Directory entries as raw name bytes, without "." and "..".</summary>
    public static int ReadDir(byte[] path, List<byte[]> names)
    {
        var p = Zc(path);
        nint dir;
        fixed (byte* pp = p) dir = opendir(pp);
        if (dir == 0) return Marshal.GetLastPInvokeError();
        try
        {
            while (true)
            {
                var ent = readdir64(dir);
                if (ent == null)
                {
                    // null means "end" or "failed": errno (cleared before each call) tells them apart
                    if (Marshal.GetLastPInvokeError() is var re and not 0) return re;
                    break;
                }
                var name = ent + 19;
                var len = 0;
                while (len < 256 && name[len] != 0) len++;
                if (len == 1 && name[0] == '.') continue;
                if (len == 2 && name[0] == '.' && name[1] == '.') continue;
                names.Add(new ReadOnlySpan<byte>(name, len).ToArray());
            }
        }
        finally { closedir(dir); }
        return 0;
    }

    public static byte[]? GetXattr(byte[] path, string name, out int errno) => GetXattr(path, XName(name), out errno);

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte[]> _names = new();
    public static byte[] XName(string name) => _names.GetOrAdd(name, n => Z(Encoding.ASCII.GetBytes(n)));

    /// <summary>Reads one extended attribute; <paramref name="zname"/> is a null-terminated name from <see cref="XName"/>.</summary>
    public static byte[]? GetXattr(byte[] path, byte[] zname, out int errno)
    {
        errno = 0;
        var p = Zc(path);
        var buf = stackalloc byte[4096];
        fixed (byte* pp = p) fixed (byte* pn = zname)
        {
            var r = lgetxattr(pp, pn, buf, 4096);
            if (r >= 0) return new ReadOnlySpan<byte>(buf, (int)r).ToArray();
            errno = Marshal.GetLastPInvokeError();
            if (errno != 34 /* ERANGE */) return null;
            // an ACL with more than about 500 entries: read it whole (64 KB is the kernel's limit)
            errno = 0;
            var big = new byte[65536];
            fixed (byte* pb = big) r = lgetxattr(pp, pn, pb, big.Length);
            if (r < 0) { errno = Marshal.GetLastPInvokeError(); return null; }
            return big.AsSpan(0, (int)r).ToArray();
        }
    }

    [Flags] public enum XattrSet { None = 0, Acl = 1, DefaultAcl = 2, Caps = 4, Selinux = 8, Unknown = 16 }

    /// <summary>
    /// Which of the attributes VERA reads are present, in one syscall. Most files have none, so this replaces three or four
    /// lgetxattr calls per object. Returns Unknown when listing is not possible, so the caller falls back to asking directly.
    /// </summary>
    public static XattrSet ListXattrs(byte[] path)
    {
        var p = Zc(path);
        var buf = stackalloc byte[1024];
        nint r;
        fixed (byte* pp = p) r = llistxattr(pp, buf, 1024);
        if (r < 0) return Marshal.GetLastPInvokeError() == ENOTSUP ? XattrSet.None : XattrSet.Unknown;
        var set = XattrSet.None;
        var span = new ReadOnlySpan<byte>(buf, (int)r);
        while (!span.IsEmpty)
        {
            var z = span.IndexOf((byte)0); if (z < 0) z = span.Length;
            var n = span[..z];
            if (n.SequenceEqual("system.posix_acl_access"u8)) set |= XattrSet.Acl;
            else if (n.SequenceEqual("system.posix_acl_default"u8)) set |= XattrSet.DefaultAcl;
            else if (n.SequenceEqual("security.capability"u8)) set |= XattrSet.Caps;
            else if (n.SequenceEqual("security.selinux"u8)) set |= XattrSet.Selinux;
            span = z + 1 >= span.Length ? ReadOnlySpan<byte>.Empty : span[(z + 1)..];
        }
        return set;
    }

    /// <summary>Reads the first bytes of a regular file without following links, with O_NOATIME where permitted.</summary>
    public static byte[]? Head(byte[] path, int count, out int errno)
    {
        errno = 0;
        var p = Zc(path);
        int fd;
        fixed (byte* pp = p)
        {
            fd = open(pp, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC | O_NOATIME);
            if (fd < 0 && Marshal.GetLastPInvokeError() == EPERM) fd = open(pp, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        }
        if (fd < 0) { errno = Marshal.GetLastPInvokeError(); return null; }
        try
        {
            var buf = new byte[count];
            fixed (byte* pb = buf)
            {
                var r = read(fd, pb, count);
                if (r < 0) { errno = Marshal.GetLastPInvokeError(); return null; }
                return buf.AsSpan(0, (int)r).ToArray();
            }
        }
        finally { close(fd); }
    }

    public static byte[]? ReadLink(byte[] path)
    {
        var p = Zc(path);
        var buf = stackalloc byte[4096];
        fixed (byte* pp = p)
        {
            var r = readlink(pp, buf, 4096);
            return r < 0 ? null : new ReadOnlySpan<byte>(buf, (int)r).ToArray();
        }
    }

    public sealed record Passwd(string Name, uint Uid, uint Gid, string Home, string Shell);
    public sealed record Group(string Name, uint Gid, List<string> Members);

    /// <summary>All accounts through NSS (files, and LDAP/SSSD where enumeration is enabled).</summary>
    public static List<Passwd> Accounts()
    {
        var list = new List<Passwd>();
        setpwent();
        try
        {
            while (true)
            {
                var p = getpwent();
                if (p == 0) break;
                var b = (byte*)p;
                list.Add(new Passwd(Str(*(nint*)(b + 0)), *(uint*)(b + 16), *(uint*)(b + 20), Str(*(nint*)(b + 32)), Str(*(nint*)(b + 40))));
            }
        }
        finally { endpwent(); }
        return list;
    }

    public static List<Group> Groups()
    {
        var list = new List<Group>();
        setgrent();
        try
        {
            while (true)
            {
                var g = getgrent();
                if (g == 0) break;
                var b = (byte*)g;
                var mem = new List<string>();
                var arr = *(nint**)(b + 24);
                if (arr != null) for (var i = 0; arr[i] != 0; i++) mem.Add(Str(arr[i]));
                list.Add(new Group(Str(*(nint*)(b + 0)), *(uint*)(b + 16), mem));
            }
        }
        finally { endgrent(); }
        return list;
    }

    private static string Str(nint p) => p == 0 ? "" : Marshal.PtrToStringUTF8(p) ?? "";
}
