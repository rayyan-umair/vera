using Vera.Core;

namespace Vera.Cli;

/// <summary>--key value, --flag and positional arguments. Options may repeat (--root a --root b).</summary>
public sealed class Args
{
    /// <summary>Options that take no value, so "vera ask --json who can read payroll" keeps the question whole.</summary>
    private static readonly HashSet<string> Flags = new()
    {
        "all", "force", "help", "json", "list", "network", "no-analyze", "no-browser", "no-bundles", "no-notify", "no-sign", "no-timeline", "show", "sudo", "test"
    };
    private static readonly HashSet<string> Values = new()
    {
        "account", "actor", "apply", "approver", "baseline", "batch", "bundles", "collector", "comment", "config", "db", "decision", "depth", "due", "exclude", "expires",
        "export", "from", "host", "import", "include", "justification", "key", "label", "level", "log", "name", "new-since", "note", "now", "org", "out", "owner", "pass",
        "path", "port", "principal", "query", "rating", "reviewer", "root", "scan", "secret", "settings", "sign", "status", "to", "use"
    };

    private readonly List<(string k, string? v)> _opts = new();
    private readonly List<string> _pos = new();
    public string Command { get; } = "";

    public Args(string[] argv)
    {
        for (var i = 0; i < argv.Length; i++)
        {
            var x = argv[i];
            if (i == 0 && !x.StartsWith("--")) { Command = x; continue; }
            if (x.StartsWith("--"))
            {
                var k = x[2..];
                string? v = null;
                var eq = k.IndexOf('=');
                if (eq > 0) { v = k[(eq + 1)..]; k = k[..eq]; }
                // a mistyped option is an error: "--exlude /secret" must not quietly scan /secret
                if (!Flags.Contains(k) && !Values.Contains(k)) throw new ArgumentException($"Unknown option --{k}{Suggest(k, Flags.Concat(Values), "--")}. Run vera help for the list.");
                if (eq <= 0 && Values.Contains(k))
                    v = i + 1 < argv.Length && !argv[i + 1].StartsWith("--") ? argv[++i] : throw new ArgumentException($"--{k} needs a value");
                _opts.Add((k, v));
            }
            else _pos.Add(x);
        }
    }

    public string? Get(string k) => _opts.LastOrDefault(o => o.k == k).v;
    public List<string> All(string k) => _opts.Where(o => o.k == k && o.v is not null).Select(o => o.v!).ToList();
    public bool Has(string k) => _opts.Any(o => o.k == k);
    public int? Int(string k) => Get(k) is not { } v ? null : int.TryParse(v, out var n) ? n : throw new ArgumentException($"--{k} must be a whole number, not “{v}”");
    public DateTimeOffset? Date(string k) => Get(k) is not { } v ? null
        : DateTimeOffset.TryParse(v, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : throw new ArgumentException($"--{k} must be a date such as 2027-01-31, not “{v}”");
    public DateOnly Day(string k) => Get(k) is not { } v ? throw new ArgumentException($"--{k} is required, as a date such as 2027-01-31")
        : DateOnly.TryParseExact(v, "yyyy-MM-dd", out var d) ? d : throw new ArgumentException($"--{k} must be a date such as 2027-01-31, not “{v}”");
    /// <summary>One of a fixed set of words, matched whatever its case.</summary>
    public static T OneOf<T>(string what, string? v) where T : struct, Enum =>
        v is not null && !char.IsDigit(v.FirstOrDefault()) && Enum.TryParse<T>(v.Trim(), true, out var x) && Enum.IsDefined(x) ? x
            : throw new ArgumentException($"{what} must be one of {string.Join(", ", Enum.GetNames<T>())}{(v is null ? "" : $", not “{v}”")}");

    /// <summary>" (did you mean --exclude?)" for a near miss, otherwise nothing.</summary>
    public static string Suggest(string typed, IEnumerable<string> known, string prefix = "")
    {
        static int Distance(string a, string b)
        {
            var d = new int[a.Length + 1, b.Length + 1];
            for (var i = 0; i <= a.Length; i++) d[i, 0] = i;
            for (var j = 0; j <= b.Length; j++) d[0, j] = j;
            for (var i = 1; i <= a.Length; i++)
                for (var j = 1; j <= b.Length; j++) d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
            return d[a.Length, b.Length];
        }
        var best = known.Select(k => (k, n: Distance(typed.ToLowerInvariant(), k))).OrderBy(x => x.n).First();
        return best.n <= 2 && best.n < typed.Length ? $" (did you mean {prefix}{best.k}?)" : "";
    }
    public string? Positional(int i) => i < _pos.Count ? _pos[i] : null;
}

/// <summary>
/// File and account names come from the scanned system, and a name may hold terminal escape sequences that rewrite the
/// screen. Everything VERA prints passes through here: its own colour codes stay, any other control character is spelled out.
/// </summary>
public sealed class SafeWriter(TextWriter inner) : TextWriter
{
    private static readonly System.Text.RegularExpressions.Regex Bad = new("\u001b\\[[0-9;]*m|[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f\\u202a-\\u202e\\u2066-\\u2069]", System.Text.RegularExpressions.RegexOptions.Compiled);
    public static string Clean(string s) => Bad.Replace(s, m => m.Length > 1 ? m.Value : m.Value[0] < 0x100 ? $"\\x{(int)m.Value[0]:x2}" : $"\\u{(int)m.Value[0]:x4}");
    public override System.Text.Encoding Encoding => inner.Encoding;
    public override void Write(char c) { if (c is '\n' or '\r' or '\t' || !char.IsControl(c)) inner.Write(c); else inner.Write(Clean(c.ToString())); }
    public override void Write(string? s) => inner.Write(s is null ? null : Clean(s));
    public override void WriteLine(string? s) => inner.WriteLine(s is null ? null : Clean(s));
    public override void WriteLine() => inner.WriteLine();
    public override void Flush() => inner.Flush();
}

/// <summary>Terminal output in VERA's voice: quiet, aligned, colour only where it carries meaning.</summary>
public static class Ui
{
    private static readonly bool Colour = Init();

    // Windows consoles show colour codes as text (←[38;2;…m) unless the program turns on VT processing, and the
    // OEM code page prints ✓ as √. Both are fixed for an interactive console only: when output is piped,
    // the reader decodes it with its own code page, and colour is off anyway.
    private static bool Init()
    {
        if (Console.IsOutputRedirected || Environment.GetEnvironmentVariable("NO_COLOR") is not null) return false;
        if (!OperatingSystem.IsWindows()) return true;
        try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }
        try
        {
            var h = GetStdHandle(-11);
            return GetConsoleMode(h, out var mode) && ((mode & 0x4) != 0 || SetConsoleMode(h, mode | 0x4));
        }
        catch { return false; }
    }
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] private static extern nint GetStdHandle(int n);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] private static extern bool GetConsoleMode(nint h, out uint mode);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] private static extern bool SetConsoleMode(nint h, uint mode);
    private static string C(string code) => Colour ? $"\u001b[{code}m" : "";
    public static string Reset => C("0");
    public static string Dim => C("2");
    public static string Green => C("38;2;18;128;92");
    public static string Red => C("38;2;185;58;38");
    public static string Amber => C("38;2;201;115;31");
    public static string Ochre => C("38;2;168;139;30");
    public static string Slate => C("38;2;94;110;134");
    public static string Bold(string s) => C("1") + s + Reset;
    public static string Brand(string s) => C("1") + s + Reset;

    public static string RatingColour(string r) =>
        r.StartsWith("Critical") ? Red : r.StartsWith("High") ? Amber : r.StartsWith("Medium") ? Ochre : r.StartsWith("Low") ? Slate : "";

    public static string Source(TimelineSource s) => s switch
    {
        TimelineSource.SnapshotDiff => "snapshot diff",
        TimelineSource.Timestamp => "file timestamp",
        TimelineSource.WindowsSecurityLog => "Security log",
        TimelineSource.Auditd => "auditd",
        TimelineSource.Journald => "journald",
        TimelineSource.AuthLog => "auth log",
        _ => "wtmp"
    };

    public static void Done(string s) => Console.WriteLine($"{Green}■{Reset} {s}");
    public static void Stamp(string s) => Console.WriteLine($"{Green}{C("1")}✓ {s}{Reset}");
    public static void Warn(string s) => Console.WriteLine($"{Amber}▲{Reset} {s}");
    public static void Note(string s) => Console.WriteLine($"{Dim}· {s}{Reset}");
    public static void Step(string s) => Console.WriteLine($"{Dim}→ {s}{Reset}");
    public static void Error(string s) => Console.Error.WriteLine($"{Red}✗{Reset} {s}");
    public static void Progress(string s) { if (!Console.IsOutputRedirected) Console.Error.Write($"\r{Dim}{(s.Length > 110 ? s[..110] : s),-110}{Reset}\r"); }

    public static void Table(string[] head, IEnumerable<string[]> rows, Func<string[], int, string?>? colour = null)
    {
        var list = rows.ToList();
        var width = Math.Max(80, Console.IsOutputRedirected ? 160 : Console.WindowWidth);
        var w = head.Select((h, i) => Math.Min(i == head.Length - 1 ? 200 : 48, Math.Max(h.Length, list.Count == 0 ? 0 : list.Max(r => (r[i] ?? "").Length)))).ToArray();
        var total = w.Sum() + 2 * (w.Length - 1);
        if (total > width) w[^1] = Math.Max(20, w[^1] - (total - width));
        string Cell(string s, int n) => (s = s.Replace('\n', ' ').Replace('\r', ' ').Replace('\t', ' ')).Length > n ? s[..(n - 1)] + "…" : s.PadRight(n);
        Console.WriteLine(Dim + string.Join("  ", head.Select((h, i) => Cell(h.ToUpperInvariant(), w[i]))) + Reset);
        foreach (var r in list)
            Console.WriteLine(string.Join("  ", r.Select((c, i) => (colour?.Invoke(r, i) ?? "") + Cell(c ?? "", w[i]) + (colour?.Invoke(r, i) is { Length: > 0 } ? Reset : ""))));
    }
}
