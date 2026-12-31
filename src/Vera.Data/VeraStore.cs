using Vera.Core;
using Vera.Engine;

namespace Vera.Data;

public sealed class ScanSummary
{
    public string Id { get; set; } = "";
    public string HostId { get; set; } = "";
    public string HostName { get; set; } = "";
    public Platform Platform { get; set; }
    public DateTimeOffset Finished { get; set; }
    public long Objects { get; set; }
    public long Errors { get; set; }
    public string? Label { get; set; }
    public string? Hash { get; set; }
}

/// <summary>The VERA database: every scan, the register, classifications, reviews and saved queries.</summary>
public sealed class VeraStore : IDisposable
{
    private readonly SqliteDb _db;
    public string Path { get; }

    private static readonly (string table, Type type, bool perScan, string? pk, string[] idx)[] Schema =
    {
        ("hosts", typeof(HostInfo), false, "id", Array.Empty<string>()),
        ("scans", typeof(ScanInfo), false, "id", new[] { "host_id" }),
        ("scan_hosts", typeof(HostInfo), true, null, new[] { "scan_id" }),
        ("fs_objects", typeof(FsObject), true, null, new[] { "scan_id, path", "scan_id, set_hash" }),
        ("permission_sets", typeof(PermissionSet), true, null, new[] { "scan_id, hash" }),
        ("streams", typeof(StreamInfo), true, null, new[] { "scan_id" }),
        ("shares", typeof(ShareInfo), true, null, new[] { "scan_id" }),
        ("mounts", typeof(MountInfo), true, null, new[] { "scan_id" }),
        ("principals", typeof(Principal), true, null, new[] { "scan_id, id" }),
        ("memberships", typeof(Membership), true, null, new[] { "scan_id" }),
        ("sudo_rules", typeof(SudoRule), true, null, new[] { "scan_id" }),
        ("ssh_keys", typeof(SshKey), true, null, new[] { "scan_id" }),
        ("scan_errors", typeof(ScanError), true, null, new[] { "scan_id" }),
        ("timeline_events", typeof(TimelineEvent), true, null, new[] { "scan_id", "path", "account_id" }),
        ("findings", typeof(Finding), false, "id", new[] { "fingerprint", "host_id" }),
        ("finding_instances", typeof(FindingInstance), false, null, new[] { "finding_id" }),
        ("finding_events", typeof(FindingEvent), false, null, new[] { "finding_id" }),
        ("risk_acceptances", typeof(RiskAcceptance), false, "finding_id", Array.Empty<string>()),
        ("review_decisions", typeof(ReviewDecision), false, "id", new[] { "host_id, path" }),
        ("classifications", typeof(ClassificationTag), false, "host_id, path", Array.Empty<string>()),
        ("saved_queries", typeof(QueryDef), false, "id", Array.Empty<string>()),
    };

    public VeraStore(string path)
    {
        Path = path;
        _db = new SqliteDb(path);
        foreach (var (table, type, perScan, pk, idx) in Schema)
        {
            _db.Exec(Mapper.CreateTable(type, table, perScan ? new[] { ("scan_id", "TEXT NOT NULL") } : null, pk));
            // a database from an earlier version lacks columns added since: add them empty
            var have = Columns(table);
            foreach (var p in Mapper.Props(type).Where(p => !have.Contains(Mapper.Col(p.Name)))) _db.Exec($"ALTER TABLE {table} ADD COLUMN \"{Mapper.Col(p.Name)}\" {Mapper.SqlType(p.PropertyType)}");
            var n = 0;
            foreach (var i in idx) _db.Exec($"CREATE INDEX IF NOT EXISTS ix_{table}_{n++} ON {table} ({i})");
        }
        _db.Exec("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)");
        _db.Exec("INSERT OR IGNORE INTO meta VALUES ('schema', '3')");
    }

    private HashSet<string> Columns(string table)
    {
        using var st = _db.Prepare($"PRAGMA table_info({table})");
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (st.Step()) if (st.Text(1) is { } c) set.Add(c);
        return set;
    }

    private string? Meta(string key)
    {
        using var st = _db.Prepare("SELECT value FROM meta WHERE key = ?");
        st.BindAll(key);
        return st.Step() ? st.Text(0) : null;
    }

    private void SetMeta(string key, string value) { using var st = _db.Prepare("INSERT OR REPLACE INTO meta VALUES (?, ?)"); st.BindAll(key, value).Step(); }

    public static string SqliteVersion => SqliteDb.Version;

    // ───── generic ─────
    private void Insert<T>(string table, IEnumerable<T> rows, string? scanId = null, bool replace = false)
    {
        var acc = Mapper.Accessors(typeof(T));
        var cols = (scanId is null ? Array.Empty<string>() : new[] { "scan_id" }).Concat(acc.Select(p => p.Column)).ToList();
        using var st = _db.Prepare($"INSERT {(replace ? "OR REPLACE " : "")}INTO {table} ({string.Join(",", cols.Select(c => "\"" + c + "\""))}) VALUES ({string.Join(",", cols.Select(_ => "?"))})");
        foreach (var r in rows)
        {
            var i = 1;
            if (scanId is not null) st.Bind(i++, scanId);
            foreach (var p in acc) st.Bind(i++, Mapper.ToDb(p.Get(r!)));
            st.Step();
            st.Reset();
        }
    }

    private List<T> Select<T>(string table, string where = "1=1", params object?[] args) where T : new()
    {
        var byCol = Mapper.Accessors(typeof(T)).ToDictionary(p => p.Column);
        using var st = _db.Prepare($"SELECT * FROM {table} WHERE {where} ORDER BY rowid");   // insertion order: "latest" depends on it
        st.BindAll(args);
        // resolve columns to accessors once, not once per row
        var map = new Mapper.Accessor?[st.Columns];
        for (var i = 0; i < map.Length; i++) map[i] = byCol.GetValueOrDefault(st.Name(i));
        var pool = new Dictionary<int, List<string>>();
        var list = new List<T>();
        while (st.Step())
        {
            var o = new T();
            for (var i = 0; i < map.Length; i++)
            {
                var a = map[i];
                if (a is null) continue;
                object? v;
                if (a.SetInt is not null)
                {
                    if (st.Type(i) == 1 /* INTEGER */) { a.SetInt(o!, st.Long(i)); continue; }
                    v = Mapper.FromDb(st.Value(i), a.Type);
                }
                else if (a.Under == typeof(string)) v = a.Column is "path" or "id" or "path_bytes" ? st.Text(i) : st.Text(i, pool);   // unique per row: pooling only costs
                else if (a.IsEnum) { var t = st.Text(i, pool); v = t is null ? (a.Type != a.Under ? null : Activator.CreateInstance(a.Type)) : Mapper.EnumValue(a.Under, t); }
                else v = Mapper.FromDb(st.Value(i), a.Type);
                a.Set(o!, v);
            }
            list.Add(o);
        }
        return list;
    }

    private long Scalar(string sql, params object?[] args)
    {
        using var st = _db.Prepare(sql);
        st.BindAll(args);
        return st.Step() ? st.Long(0) : 0;
    }

    // ───── scans ─────
    public void SaveScan(ScanData d)
    {
        _db.InTransaction(() =>
        {
            var id = d.Scan.Id;
            foreach (var (table, _, perScan, _, _) in Schema.Where(s => s.perScan)) _db.Exec($"DELETE FROM {table} WHERE scan_id = '{id.Replace("'", "''")}'");
            // the host as this scan saw it (audit rules, PATH) stays with the scan; the shared row follows the newest scan only
            Insert("scan_hosts", new[] { d.Host }, id);
            if (!Ordered(d.Host.Id).Any(s => s.Finished > d.Scan.Finished)) Insert("hosts", new[] { d.Host }, replace: true);
            Insert("scans", new[] { d.Scan }, replace: true);
            Insert("fs_objects", d.Objects, id);
            Insert("permission_sets", d.Sets.Values, id);
            Insert("streams", d.Streams, id);
            Insert("shares", d.Shares, id);
            Insert("mounts", d.Mounts, id);
            Insert("principals", d.Principals, id);
            Insert("memberships", d.Memberships, id);
            Insert("sudo_rules", d.SudoRules, id);
            Insert("ssh_keys", d.SshKeys, id);
            Insert("scan_errors", d.Errors, id);
            Insert("timeline_events", d.Events, id);
        });
    }

    private List<FsObject> LoadObjects(string scanId) { using (Perf.Stage("load objects")) return Select<FsObject>("fs_objects", "scan_id = ?", scanId); }

    public ScanData LoadScan(string scanId)
    {
        var scan = Select<ScanInfo>("scans", "id = ?", scanId).SingleOrDefault() ?? throw new KeyNotFoundException($"No scan {scanId}");
        var d = new ScanData
        {
            Scan = scan,
            Host = Select<HostInfo>("scan_hosts", "scan_id = ?", scanId).FirstOrDefault() ?? Select<HostInfo>("hosts", "id = ?", scan.HostId).Single(),
            Objects = LoadObjects(scanId),
            Sets = Select<PermissionSet>("permission_sets", "scan_id = ?", scanId).ToDictionary(s => s.Hash),
            Streams = Select<StreamInfo>("streams", "scan_id = ?", scanId),
            Shares = Select<ShareInfo>("shares", "scan_id = ?", scanId),
            Mounts = Select<MountInfo>("mounts", "scan_id = ?", scanId),
            Principals = Select<Principal>("principals", "scan_id = ?", scanId),
            Memberships = Select<Membership>("memberships", "scan_id = ?", scanId),
            SudoRules = Select<SudoRule>("sudo_rules", "scan_id = ?", scanId),
            SshKeys = Select<SshKey>("ssh_keys", "scan_id = ?", scanId),
            Errors = Select<ScanError>("scan_errors", "scan_id = ?", scanId),
            Events = Select<TimelineEvent>("timeline_events", "scan_id = ?", scanId),
        };
        d.Reindex();
        return d;
    }

    public List<ScanSummary> Scans(string? hostId = null)
    {
        var scans = hostId is null ? Select<ScanInfo>("scans") : Select<ScanInfo>("scans", "host_id = ?", hostId);
        var hosts = Select<HostInfo>("hosts").ToDictionary(h => h.Id);
        return scans.OrderBy(s => s.Finished).Select(s => new ScanSummary
        {
            Id = s.Id, HostId = s.HostId, HostName = hosts.TryGetValue(s.HostId, out var h) ? h.Name : s.HostId, Platform = h?.Platform ?? Platform.Linux,
            Finished = s.Finished, Label = s.Label, Hash = s.Hash,
            Objects = Scalar("SELECT COUNT(*) FROM fs_objects WHERE scan_id = ?", s.Id), Errors = Scalar("SELECT COUNT(*) FROM scan_errors WHERE scan_id = ?", s.Id)
        }).ToList();
    }

    /// <summary>Scan records in time order, without counting their rows (that is slow on a large database).</summary>
    private List<ScanInfo> Ordered(string? hostId = null) =>
        (hostId is null ? Select<ScanInfo>("scans") : Select<ScanInfo>("scans", "host_id = ?", hostId)).OrderBy(s => s.Finished).ToList();

    public string? LatestScan(string? hostId = null) => Ordered(hostId).LastOrDefault()?.Id;
    public string? PreviousScan(string scanId)
    {
        var me = Select<ScanInfo>("scans", "id = ?", scanId).FirstOrDefault();
        return me is null ? null : Ordered(me.HostId).LastOrDefault(s => s.Finished < me.Finished)?.Id;
    }

    /// <summary>
    /// The newer scan this host's findings were already judged on, or null when <paramref name="scan"/> may be applied.
    /// Applying an older scan would "verify" or "reopen" findings from how the system used to be.
    /// </summary>
    public string? NewerAnalysed(ScanInfo scan)
    {
        var last = Meta("analysed:" + scan.HostId);
        // databases from before this was recorded: the newest scan that raised or saw a finding
        var id = last ?? Ordered(scan.HostId).LastOrDefault(s => Scalar("SELECT COUNT(*) FROM finding_instances WHERE scan_id = ?", s.Id) > 0)?.Id;
        if (id is null || id == scan.Id) return null;
        return Select<ScanInfo>("scans", "id = ?", id).FirstOrDefault() is { } s2 && s2.Finished > scan.Finished ? id : null;
    }

    public void MarkAnalysed(ScanInfo scan) => SetMeta("analysed:" + scan.HostId, scan.Id);
    public List<HostInfo> Hosts() => Select<HostInfo>("hosts");

    // ───── register ─────
    public FindingRegister LoadRegister()
    {
        var r = new FindingRegister { Revision = Rev() };
        r.Findings.AddRange(Select<Finding>("findings").OrderBy(f => FindingRegister.IdNumber(f.Id)));
        r.Instances.AddRange(Select<FindingInstance>("finding_instances"));
        r.Events.AddRange(Select<FindingEvent>("finding_events").OrderBy(e => e.Time));
        r.Acceptances.AddRange(Select<RiskAcceptance>("risk_acceptances"));
        return r;
    }

    private long Rev() => long.TryParse(Meta("register"), out var n) ? n : 0;

    /// <summary>
    /// Saves the register as a whole. If another program saved it after <paramref name="r"/> was loaded, saving would drop
    /// that work (a plan entered in the app while a scheduled scan was analysing), so it is refused and nothing changes.
    /// </summary>
    public void SaveRegister(FindingRegister r)
    {
        _db.InTransaction(() =>
        {
            if (Rev() != r.Revision) throw new LifecycleException("The findings were changed by another VERA window or a scheduled scan in the meantime. Nothing was saved; please try again.");
            SetMeta("register", (r.Revision + 1).ToString());
            _db.Exec("DELETE FROM findings; DELETE FROM finding_instances; DELETE FROM finding_events; DELETE FROM risk_acceptances");
            Insert("findings", r.Findings);
            Insert("finding_instances", r.Instances);
            Insert("finding_events", r.Events);
            Insert("risk_acceptances", r.Acceptances);
        });
        r.Revision++;
    }

    // ───── classification, reviews, queries ─────
    public List<ClassificationTag> Classifications(string? hostId = null) =>
        hostId is null ? Select<ClassificationTag>("classifications") : Select<ClassificationTag>("classifications", "host_id = ?", hostId);

    public void Classify(ClassificationTag t) => Insert("classifications", new[] { t }, replace: true);

    public void Unclassify(string hostId, string path) { using var s = _db.Prepare("DELETE FROM classifications WHERE host_id = ? AND path = ?"); s.BindAll(hostId, path).Step(); }

    public List<ReviewDecision> Reviews(string? hostId = null) =>
        hostId is null ? Select<ReviewDecision>("review_decisions") : Select<ReviewDecision>("review_decisions", "host_id = ?", hostId);

    public void AddReview(ReviewDecision d) => Insert("review_decisions", new[] { d }, replace: true);

    public List<QueryDef> SavedQueries() => Select<QueryDef>("saved_queries");
    public void SaveQuery(QueryDef q) => Insert("saved_queries", new[] { q }, replace: true);

    public void Dispose() => _db.Dispose();
}
