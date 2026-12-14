using Vera.Core;

namespace Vera.Cli;

/// <summary>--key value, --flag and positional arguments. Options may repeat (--root a --root b).</summary>
public sealed class Args
{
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
                else if (i + 1 < argv.Length && !argv[i + 1].StartsWith("--")) v = argv[++i];
                _opts.Add((k, v));
            }
            else _pos.Add(x);
        }
    }

    public string? Get(string k) => _opts.LastOrDefault(o => o.k == k).v;
    public List<string> All(string k) => _opts.Where(o => o.k == k && o.v is not null).Select(o => o.v!).ToList();
    public bool Has(string k) => _opts.Any(o => o.k == k);
    public int? Int(string k) => Get(k) is { } v ? int.Parse(v) : null;
    public DateTimeOffset? Date(string k) => Get(k) is { } v ? DateTimeOffset.Parse(v, System.Globalization.CultureInfo.InvariantCulture) : null;
    public string? Positional(int i) => i < _pos.Count ? _pos[i] : null;
}

/// <summary>Terminal output in VERA's voice: quiet, aligned, colour only where it carries meaning.</summary>
public static class Ui
{
    private static readonly bool Colour = !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("NO_COLOR") is null;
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
        string Cell(string s, int n) => s.Length > n ? s[..(n - 1)] + "…" : s.PadRight(n);
        Console.WriteLine(Dim + string.Join("  ", head.Select((h, i) => Cell(h.ToUpperInvariant(), w[i]))) + Reset);
        foreach (var r in list)
            Console.WriteLine(string.Join("  ", r.Select((c, i) => (colour?.Invoke(r, i) ?? "") + Cell(c ?? "", w[i]) + (colour?.Invoke(r, i) is { Length: > 0 } ? Reset : ""))));
    }
}
