using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Vera.Core;

namespace Vera.Engine;

/// <summary>A saved Discovery query: what it finds, why it matters, and the shell command that would find the same set.</summary>
public sealed class QueryDef
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>"both", "linux" or "windows".</summary>
    public string Platform { get; set; } = "both";
    /// <summary>"objects", "streams" or "sshkeys".</summary>
    public string Source { get; set; } = "objects";
    public string Finds { get; set; } = "";
    public string Why { get; set; } = "";
    public string Command { get; set; } = "";
    public JsonNode? Filter { get; set; }
    public bool BuiltIn { get; set; } = true;

    public bool RunsOn(Platform p) => Platform == "both" || string.Equals(Platform, p.ToString(), StringComparison.OrdinalIgnoreCase);
}

public sealed class DiscoveryRow
{
    public string Path { get; set; } = "";
    public string Type { get; set; } = "";
    public string Owner { get; set; } = "";
    public string Permissions { get; set; } = "";
    public long Size { get; set; }
    public DateTimeOffset Modified { get; set; }
    public string Note { get; set; } = "";
}

public sealed class DiscoveryResult
{
    public QueryDef Query { get; set; } = new();
    public List<DiscoveryRow> Rows { get; set; } = new();
    public double Milliseconds { get; set; }
    public int Scanned { get; set; }
    /// <summary>The row limit was reached: there are more matches than rows.</summary>
    public bool Truncated { get; set; }
}

/// <summary>
/// Evaluates Discovery queries over a stored scan. A filter is JSON:
/// {"all":[{"field":"hidden","eq":true},{"field":"path","under":["/tmp","/dev/shm"]}]}, with "any" and "not" too.
/// Operators: eq, ne, in, under, gt, gte, lt, lte, matches, contains, present.
/// </summary>
public sealed class DiscoveryEngine
{
    private readonly ScanData _d;
    private readonly ClassificationResolver _cls;
    private readonly RulesConfig _cfg;
    private readonly HashSet<string>? _newSince;
    private readonly Dictionary<string, Func<FsObject, object?>> _fields;

    public DiscoveryEngine(ScanData d, ClassificationResolver cls, RulesConfig cfg, ScanData? since = null)
    {
        _d = d; _cls = cls; _cfg = cfg;
        if (since is not null)
            _newSince = SnapshotDiff.Compare(since, d).Where(i => i.Kind != DiffKind.Removed).Select(i => i.Path).ToHashSet();
        var now = Time.Unix(d.Scan.Finished == default ? DateTimeOffset.UtcNow : d.Scan.Finished);
        var principals = d.Principals.Select(p => p.Id).ToHashSet();
        var temps = cfg.TempPaths.For(d.Platform);
        _fields = new(StringComparer.OrdinalIgnoreCase)
        {
            ["path"] = o => o.Path,
            ["name"] = o => o.Name,
            ["type"] = o => o.Type.ToString().ToLowerInvariant(),
            ["hidden"] = o => o.IsHidden,
            ["oddName"] = o => PathUtil.IsOddName(o.Name),
            ["exec"] = o => o.Exec is ExecFormat.Elf or ExecFormat.Pe,
            ["execFormat"] = o => o.Exec.ToString().ToLowerInvariant(),
            ["setuid"] = o => Modes.IsSetuid(d.SetOf(o).Mode),
            ["setgid"] = o => Modes.IsSetgid(d.SetOf(o).Mode),
            ["sticky"] = o => Modes.IsSticky(d.SetOf(o).Mode),
            ["worldWritable"] = o => WorldWritable(o),
            ["inWritablePlace"] = o => temps.Any(t => PathUtil.IsStrictlyUnder(o.Path, t, d.Platform)) || (o.ParentPath is { } pp && d.Get(pp) is { } par && WorldWritable(par)),
            ["unowned"] = o => { var s = d.SetOf(o); return (s.OwnerId is not null && !principals.Contains(s.OwnerId)) || (s.GroupId is not null && !principals.Contains(s.GroupId)); },
            ["immutable"] = o => (o.Attributes & ObjAttr.Immutable) != 0,
            ["appendOnly"] = o => (o.Attributes & ObjAttr.AppendOnly) != 0,
            ["systemAttr"] = o => (o.Attributes & ObjAttr.System) != 0,
            ["hasCaps"] = o => o.Capabilities is { Length: > 0 },
            ["caps"] = o => o.Capabilities ?? "",
            ["unpackaged"] = o => o.Package is null,
            ["package"] = o => o.Package,
            ["size"] = o => o.Size,
            ["mtimeDays"] = o => (now - o.Mtime) / 86400.0,
            ["ctimeDays"] = o => (now - Math.Max(o.Ctime, o.Mtime)) / 86400.0,
            ["classification"] = o => _cls.Of(o.Path).ToString(),
            ["owner"] = o => d.NameOf(d.SetOf(o).OwnerId),
            ["group"] = o => d.NameOf(d.SetOf(o).GroupId),
            ["mode"] = o => Convert.ToString(d.SetOf(o).Mode & 0xFFF, 8),
            ["hasAcl"] = o => d.SetOf(o).HasExtendedAcl,
            ["new"] = o => _newSince is null || _newSince.Contains(o.Path),
        };
    }

    private bool WorldWritable(FsObject o)
    {
        if (_d.Platform != Platform.Linux) return false;
        var s = _d.SetOf(o);
        var other = s.Entries.FirstOrDefault(e => e.Kind == EntryKind.Other)?.Bits ?? 0;
        return o.IsDir ? (other & 3) == 3 && !Modes.IsSticky(s.Mode) : (other & 2) != 0 && o.Type == ObjectType.File;
    }

    public DiscoveryResult Run(QueryDef q, int limit = 5000)
    {
        var sw = Stopwatch.StartNew();
        var res = new DiscoveryResult { Query = q };
        if (q.Source == "sshkeys")
        {
            foreach (var k in _d.SshKeys)
                res.Rows.Add(new DiscoveryRow { Path = k.File, Type = k.KeyType, Owner = _d.NameOf(k.AccountId), Permissions = Convert.ToString(k.FileMode & 0x1FF, 8), Note = $"{k.Fingerprint}{(k.Options is null ? "" : " · options: " + k.Options)}{(k.Comment is null ? "" : " · " + k.Comment)}" });
            res.Scanned = _d.SshKeys.Count;
        }
        else if (q.Source == "streams")
        {
            foreach (var s in _d.Streams.Where(s => !s.Name.Equals("Zone.Identifier", StringComparison.OrdinalIgnoreCase)))
                res.Rows.Add(new DiscoveryRow { Path = $"{s.Path}:{s.Name}", Type = "stream", Size = s.Size, Note = s.Exec == ExecFormat.None ? "" : $"{s.Exec} executable content" });
            res.Scanned = _d.Streams.Count;
        }
        else
        {
            var pred = q.Filter is null ? (_ => true) : Compile(q.Filter);
            foreach (var o in _d.Objects)
            {
                if (o.IsAncestor) continue;
                res.Scanned++;
                if (_newSince is not null && !_newSince.Contains(o.Path)) continue;
                if (!pred(o)) continue;
                var s = _d.SetOf(o);
                res.Rows.Add(new DiscoveryRow
                {
                    Path = o.Path, Type = o.Type.ToString().ToLowerInvariant(), Owner = $"{_d.NameOf(s.OwnerId)}{(_d.Platform == Platform.Linux ? ":" + _d.NameOf(s.GroupId) : "")}",
                    Permissions = _d.Platform == Platform.Linux ? Modes.ToString(s.Mode, o.Type, s.HasExtendedAcl) : $"{s.Entries.Count} ACEs",
                    Size = o.Size, Modified = Time.FromUnix(o.Mtime), Note = Note(o)
                });
                if (res.Rows.Count >= limit) { res.Truncated = true; break; }
            }
        }
        res.Milliseconds = sw.Elapsed.TotalMilliseconds;
        return res;
    }

    private string Note(FsObject o)
    {
        var n = new List<string>();
        if (o.Exec != ExecFormat.None) n.Add(o.Exec.ToString());
        if (o.Capabilities is { } c) n.Add(c);
        if ((o.Attributes & ObjAttr.Immutable) != 0) n.Add("immutable");
        if ((o.Attributes & ObjAttr.AppendOnly) != 0) n.Add("append-only");
        if (o.Package is { } p) n.Add("pkg " + p);
        if (PathUtil.IsOddName(o.Name)) n.Add($"odd name \"{o.Name}\"");
        return string.Join(" · ", n);
    }

    public Func<FsObject, bool> Compile(JsonNode node)
    {
        if (node is JsonObject obj)
        {
            if (obj["all"] is JsonArray all) { var ps = all.Select(n => Compile(n!)).ToList(); return o => ps.All(p => p(o)); }
            if (obj["any"] is JsonArray any) { var ps = any.Select(n => Compile(n!)).ToList(); return o => ps.Any(p => p(o)); }
            if (obj["not"] is JsonNode not) { var p = Compile(not); return o => !p(o); }
            var field = obj["field"]?.GetValue<string>() ?? throw new ArgumentException("filter needs a field");
            if (!_fields.TryGetValue(field, out var get)) throw new ArgumentException($"Unknown field '{field}'");
            foreach (var (op, val) in obj)
            {
                if (op == "field") continue;
                return op switch
                {
                    "eq" => o => Eq(get(o), val),
                    "ne" => o => !Eq(get(o), val),
                    "in" => o => val!.AsArray().Any(v => Eq(get(o), v)),
                    "under" => o => get(o) is string s && val!.AsArray().Any(v => PathUtil.IsStrictlyUnder(s, v!.GetValue<string>(), _d.Platform)),
                    "gt" => o => Num(get(o)) > val!.GetValue<double>(),
                    "gte" => o => Num(get(o)) >= val!.GetValue<double>(),
                    "lt" => o => Num(get(o)) < val!.GetValue<double>(),
                    "lte" => o => Num(get(o)) <= val!.GetValue<double>(),
                    "matches" => Rx(get, val!.GetValue<string>()),
                    "contains" => o => (get(o)?.ToString() ?? "").Contains(val!.GetValue<string>(), StringComparison.OrdinalIgnoreCase),
                    "present" => o => (get(o) is not null && get(o) is not "") == val!.GetValue<bool>(),
                    _ => throw new ArgumentException($"Unknown operator '{op}'")
                };
            }
        }
        throw new ArgumentException("Invalid filter");
    }

    private static Func<FsObject, bool> Rx(Func<FsObject, object?> get, string pattern)
    {
        var rx = new Regex(pattern, RegexOptions.Compiled | RegexOptions.CultureInvariant);
        return o => get(o) is string s && rx.IsMatch(s);
    }

    private static double Num(object? v) => v switch { long l => l, int i => i, double d => d, _ => double.NaN };

    private static bool Eq(object? a, JsonNode? b)
    {
        if (b is null) return a is null;
        return a switch
        {
            bool x => b.GetValueKind() is JsonValueKind.True or JsonValueKind.False && x == b.GetValue<bool>(),
            string s => b.GetValueKind() == JsonValueKind.String && string.Equals(s, b.GetValue<string>(), StringComparison.OrdinalIgnoreCase),
            long l => b.GetValueKind() == JsonValueKind.Number && l == b.GetValue<double>(),
            double d => b.GetValueKind() == JsonValueKind.Number && Math.Abs(d - b.GetValue<double>()) < 1e-9,
            _ => false
        };
    }

    public static List<QueryDef> LoadLibrary(string path) =>
        JsonSerializer.Deserialize<List<QueryDef>>(File.ReadAllText(path), Json.Pretty) ?? new();
}
