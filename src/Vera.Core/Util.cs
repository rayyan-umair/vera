using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vera.Core;

public static class Hashing
{
    public static string Sha256Hex(string s) => Sha256Hex(Encoding.UTF8.GetBytes(s));
    public static string Sha256Hex(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();
    public static string Sha256Hex(Stream s) => Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant();
}

/// <summary>Deterministic JSON: fixed property order, no whitespace, UTF-8 with non-ASCII escaped.</summary>
public static class Canonical
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Encoder = JavaScriptEncoder.Default,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string Json<T>(T value) => JsonSerializer.Serialize(value, Options);

    /// <summary>
    /// Snapshot hash: SHA-256 over objects sorted by path (ordinal), each with its full permission set,
    /// entries in stored order. Same scan content → same hash, on any machine.
    /// </summary>
    public static string SnapshotHash(ScanData d)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(string s) { sha.AppendData(Encoding.UTF8.GetBytes(s)); sha.AppendData("\n"u8); }
        Add(Json(new { d.Host.Id, d.Host.Platform, d.Scan.Roots }));
        // Objects are the bulk (hundreds of thousands): write each line straight to UTF-8 with one reused writer.
        // Byte-for-byte the same as serialising the anonymous object below; a test holds the two together.
        var buf = new System.Buffers.ArrayBufferWriter<byte>(512);
        using (var w = new Utf8JsonWriter(buf, new JsonWriterOptions { Encoder = JavaScriptEncoder.Default, SkipValidation = true }))
        {
            var objs = d.Objects.ToArray();
            Array.Sort(objs, (a, b) => string.CompareOrdinal(a.Path, b.Path));
            foreach (var o in objs)
            {
                buf.Clear(); w.Reset(buf);
                w.WriteStartObject();
                w.WriteString("Path", o.Path);
                if (o.PathBytes is null) w.WriteNull("PathBytes"); else w.WriteString("PathBytes", o.PathBytes);
                w.WriteString("Type", o.Type.ToString());
                w.WriteNumber("Size", o.Size);
                w.WriteString("Attributes", o.Attributes.ToString());
                if (o.Capabilities is null) w.WriteNull("Capabilities"); else w.WriteString("Capabilities", o.Capabilities);
                if (o.LinkTarget is null) w.WriteNull("LinkTarget"); else w.WriteString("LinkTarget", o.LinkTarget);
                w.WriteString("Exec", o.Exec.ToString());
                w.WriteString("SetHash", o.SetHash);
                w.WriteEndObject();
                w.Flush();
                sha.AppendData(buf.WrittenSpan); sha.AppendData("\n"u8);
            }
        }
        foreach (var s in d.Sets.Values.OrderBy(s => s.Hash, StringComparer.Ordinal)) Add(s.Hash);
        foreach (var x in d.Shares.OrderBy(s => s.Key, StringComparer.Ordinal)) Add(Json(x));
        foreach (var x in d.Principals.OrderBy(p => p.Id, StringComparer.Ordinal)) Add(Json(new { x.Id, x.Name, x.Kind, x.Enabled, x.Locked }));
        foreach (var x in d.Memberships.OrderBy(m => m.GroupId + "|" + m.MemberId, StringComparer.Ordinal)) Add(x.GroupId + "|" + x.MemberId);
        foreach (var x in d.SudoRules.OrderBy(r => r.Key, StringComparer.Ordinal)) Add(x.Text);
        foreach (var x in d.SshKeys.OrderBy(k => k.AccountId + k.Fingerprint, StringComparer.Ordinal)) Add(x.AccountId + "|" + x.Fingerprint);
        return Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
    }

    /// <summary>The original, straightforward definition of an object's hash line. Kept for the equivalence test.</summary>
    public static string ObjectLineReference(FsObject o) => Json(new { o.Path, o.PathBytes, o.Type, o.Size, o.Attributes, o.Capabilities, o.LinkTarget, o.Exec, o.SetHash });
}

public static class Json
{
    public static readonly JsonSerializerOptions Pretty = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };
    public static readonly JsonSerializerOptions Compact = new(Pretty) { WriteIndented = false };
    public static string Write<T>(T v, bool pretty = true) => JsonSerializer.Serialize(v, pretty ? Pretty : Compact);
    public static T Read<T>(string s) => JsonSerializer.Deserialize<T>(s, Pretty)!;
}

public static class Fingerprint
{
    /// <summary>
    /// Stable identity of a problem across scans: host, rule, target type, normalised target key and principal.
    /// The same problem in two scans always produces the same fingerprint.
    /// </summary>
    public static string Of(string hostId, string ruleId, TargetType type, string targetKey, string? principalId, Platform platform)
    {
        var key = platform == Platform.Windows ? targetKey.ToLowerInvariant().TrimEnd('\\') : targetKey;
        if (key.Length > 1 && platform == Platform.Linux) key = key.TrimEnd('/');
        return Hashing.Sha256Hex($"{hostId}|{ruleId}|{type}|{key}|{principalId ?? ""}");
    }
}

public static class PathUtil
{
    public static bool IsWindowsPath(string p) => p.Length >= 2 && (p[1] == ':' || p.StartsWith(@"\\"));

    public static char Sep(string p) => IsWindowsPath(p) ? '\\' : '/';

    public static string? Parent(string path)
    {
        if (IsWindowsPath(path))
        {
            var t = path.TrimEnd('\\');
            if (t.Length <= 2 && t.EndsWith(':')) return null;                       // "C:"
            var i = t.LastIndexOf('\\');
            if (i < 0) return null;
            if (t.StartsWith(@"\\") && t.Count(c => c == '\\') <= 3) return null;   // \\server\share
            var parent = t[..i];
            return parent.EndsWith(':') ? parent + "\\" : parent;
        }
        if (path == "/") return null;
        var j = path.TrimEnd('/').LastIndexOf('/');
        return j <= 0 ? "/" : path[..j];
    }

    public static string Name(string path)
    {
        var t = path.TrimEnd('/', '\\');
        if (t.Length == 0) return path;
        var i = t.LastIndexOfAny(new[] { '/', '\\' });
        return i < 0 ? t : t[(i + 1)..];
    }

    public static string Combine(string parent, string name)
    {
        var sep = Sep(parent);
        return parent.EndsWith(sep) ? parent + name : parent + sep + name;
    }

    public static bool IsUnderOrEqual(string path, string root, Platform platform)
    {
        var cmp = platform == Platform.Windows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(path, root, cmp)) return true;
        var sep = platform == Platform.Windows ? '\\' : '/';
        var r = root.EndsWith(sep) ? root : root + sep;
        return path.StartsWith(r, cmp);
    }

    public static bool IsStrictlyUnder(string path, string root, Platform platform) =>
        IsUnderOrEqual(path, root, platform) && !string.Equals(path, root, platform == Platform.Windows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    /// <summary>
    /// Scan roots as the collectors need them: trailing separators trimmed ("C:" means "C:\\"), duplicates removed, and parents
    /// before children, so a folder is never recorded first as the mere ancestor of a deeper root.
    /// </summary>
    public static List<string> NormaliseRoots(IEnumerable<string> roots, Platform platform)
    {
        var win = platform == Platform.Windows;
        return roots.Select(r => r.Trim()).Where(r => r.Length > 0).Select(r =>
            {
                if (win) r = r.Replace('/', '\\');
                var t = win ? r.TrimEnd('\\') : r.TrimEnd('/');
                return t.Length == 0 ? (win ? r : "/") : win && t.Length == 2 && t[1] == ':' ? t + "\\" : t;
            })
            .Distinct(win ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal).OrderBy(r => r.Length).ThenBy(r => r, StringComparer.Ordinal).ToList();
    }

    /// <summary>
    /// A test for exclusions. A plain path covers itself and everything below it; * matches within one name, ** across
    /// folders and ? one character. Excluding C:\Lab does not exclude C:\Lab2.
    /// </summary>
    public static Func<string, bool> Excluder(IEnumerable<string> patterns, Platform platform)
    {
        var win = platform == Platform.Windows;
        var plain = new List<string>();
        var globs = new List<System.Text.RegularExpressions.Regex>();
        foreach (var raw in patterns.Select(p => p.Trim()).Where(p => p.Length > 0))
        {
            var p = win ? raw.Replace('/', '\\') : raw;
            if (p.IndexOfAny(new[] { '*', '?' }) < 0) { plain.Add(NormaliseRoots(new[] { p }, platform)[0]); continue; }
            var name = win ? @"[^\\]" : "[^/]";
            var rx = System.Text.RegularExpressions.Regex.Escape(p).Replace(@"\*\*", "\u0001").Replace(@"\*", name + "*").Replace(@"\?", name).Replace("\u0001", ".*");
            globs.Add(new("^" + rx + "$", win ? System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant : System.Text.RegularExpressions.RegexOptions.None));
        }
        if (plain.Count == 0 && globs.Count == 0) return _ => false;
        return path => plain.Any(p => IsUnderOrEqual(path, p, platform)) || globs.Any(g => g.IsMatch(path));
    }

    /// <summary>Names made only of dots or spaces, or containing control characters, e.g. "...", " ", "..\u0007".</summary>
    public static bool IsOddName(string name) =>
        name.Length > 0 && name != "." && name != ".." &&
        (name.All(c => c == '.' || c == ' ') || name.Any(char.IsControl) || name.EndsWith(' ') || name.StartsWith(' '));

    public static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\n", "\\n");
}

public static class Shell
{
    /// <summary>POSIX single-quote escaping: abc'd → 'abc'\''d'.</summary>
    /// <remarks>Names with control characters use $'…' with the characters written out, so pasting a command never sends raw escapes.</remarks>
    public static string Posix(string s) => s.Any(char.IsControl)
        ? "$'" + string.Concat(s.Select(c => c switch { '\\' => @"\\", '\'' => @"\'", '\n' => @"\n", '\t' => @"\t", '\r' => @"\r", _ => char.IsControl(c) ? $@"\u{(int)c:x4}" : c.ToString() })) + "'"
        : "'" + s.Replace("'", "'\\''") + "'";
    /// <summary>PowerShell single-quote escaping: abc'd → 'abc''d'.</summary>
    public static string Pwsh(string s) => "'" + s.Replace("'", "''") + "'";
}

public static class Modes
{
    public const int SetUid = 0x800, SetGid = 0x400, Sticky = 0x200;
    public static bool IsSetuid(int m) => (m & SetUid) != 0;
    public static bool IsSetgid(int m) => (m & SetGid) != 0;
    public static bool IsSticky(int m) => (m & Sticky) != 0;

    /// <summary>ls-style string, e.g. drwxr-sr-t+.</summary>
    public static string ToString(int mode, ObjectType type, bool acl)
    {
        var sb = new StringBuilder(11);
        sb.Append(type switch { ObjectType.Directory => 'd', ObjectType.Symlink => 'l', ObjectType.Other => '?', _ => '-' });
        string tri(int bits, bool special, char sch, char Sch)
        {
            var r = (bits & 4) != 0 ? 'r' : '-';
            var w = (bits & 2) != 0 ? 'w' : '-';
            var x = (bits & 1) != 0;
            var c = special ? (x ? sch : Sch) : (x ? 'x' : '-');
            return $"{r}{w}{c}";
        }
        sb.Append(tri((mode >> 6) & 7, IsSetuid(mode), 's', 'S'));
        sb.Append(tri((mode >> 3) & 7, IsSetgid(mode), 's', 'S'));
        sb.Append(tri(mode & 7, IsSticky(mode), 't', 'T'));
        if (acl) sb.Append('+');
        return sb.ToString();
    }

    public static string Rwx(uint bits) =>
        $"{((bits & 4) != 0 ? 'r' : '-')}{((bits & 2) != 0 ? 'w' : '-')}{((bits & 1) != 0 ? 'x' : '-')}";
}

/// <summary>Well-known SIDs and their display names.</summary>
public static class WellKnown
{
    public const string Everyone = "S-1-1-0", AuthenticatedUsers = "S-1-5-11", Interactive = "S-1-5-4", Network = "S-1-5-2",
        System = "S-1-5-18", Administrators = "S-1-5-32-544", Users = "S-1-5-32-545", Guests = "S-1-5-32-546",
        BackupOperators = "S-1-5-32-551", OwnerRights = "S-1-3-4", CreatorOwner = "S-1-3-0", CreatorGroup = "S-1-3-1",
        TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    private static readonly Dictionary<string, string> Names = new()
    {
        [Everyone] = "Everyone", [AuthenticatedUsers] = "NT AUTHORITY\\Authenticated Users", [Interactive] = "NT AUTHORITY\\INTERACTIVE",
        [Network] = "NT AUTHORITY\\NETWORK", [System] = "NT AUTHORITY\\SYSTEM", [Administrators] = "BUILTIN\\Administrators",
        [Users] = "BUILTIN\\Users", [Guests] = "BUILTIN\\Guests", [BackupOperators] = "BUILTIN\\Backup Operators",
        [OwnerRights] = "OWNER RIGHTS", [CreatorOwner] = "CREATOR OWNER", [CreatorGroup] = "CREATOR GROUP",
        [TrustedInstaller] = "NT SERVICE\\TrustedInstaller", ["linux:other"] = "other (everyone else)"
    };

    public static string? Name(string sid) => Names.TryGetValue(sid, out var n) ? n : null;

    public static bool IsDomainUsers(string sid) => sid.StartsWith("S-1-5-21-") && sid.EndsWith("-513");
    public static bool IsAccountDomainSid(string sid) => sid.StartsWith("S-1-5-21-");
}

public static class Time
{
    public static DateTimeOffset FromUnix(long s) => DateTimeOffset.FromUnixTimeSeconds(s);
    public static long Unix(DateTimeOffset t) => t.ToUnixTimeSeconds();
}

/// <summary>Stage timings, printed to stderr when VERA_PROFILE=1. Costs nothing otherwise.</summary>
public static class Perf
{
    public static readonly bool On = Environment.GetEnvironmentVariable("VERA_PROFILE") == "1";
    public static IDisposable Stage(string name) => On ? new Timer(name) : Null.Instance;
    private sealed class Null : IDisposable { public static readonly Null Instance = new(); public void Dispose() { } }
    private sealed class Timer : IDisposable
    {
        private readonly string _n; private readonly System.Diagnostics.Stopwatch _sw = System.Diagnostics.Stopwatch.StartNew(); private readonly long _mem = GC.GetTotalAllocatedBytes();
        public Timer(string n) => _n = n;
        public void Dispose() => Console.Error.WriteLine($"  ⏱ {_n,-28} {_sw.Elapsed.TotalMilliseconds,9:N0} ms  {(GC.GetTotalAllocatedBytes() - _mem) / 1048576.0,8:N1} MB alloc");
    }
}
