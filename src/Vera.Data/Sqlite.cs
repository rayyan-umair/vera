using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace Vera.Data;

/// <summary>
/// A minimal SQLite binding over the copy the operating system already ships:
/// winsqlite3.dll (Windows 10 and later) or libsqlite3.so.0 (every mainstream Linux).
/// </summary>
internal static unsafe class Native
{
    private const string Lib = "vera_sqlite3";

    static Native()
    {
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, (name, asm, path) =>
        {
            if (name != Lib) return 0;
            var candidates = OperatingSystem.IsWindows() ? new[] { "winsqlite3", "sqlite3" }
                           : OperatingSystem.IsMacOS() ? new[] { "libsqlite3.dylib", "libsqlite3.0.dylib" }
                           : new[] { "libsqlite3.so.0", "libsqlite3.so" };
            foreach (var c in candidates) if (NativeLibrary.TryLoad(c, asm, path, out var h)) return h;
            throw new DllNotFoundException("SQLite not found. Linux: install libsqlite3-0. Windows: needs Windows 10 or later (winsqlite3.dll).");
        });
    }

    public const int OK = 0, ROW = 100, DONE = 101;
    public const int OPEN_READWRITE = 2, OPEN_CREATE = 4, OPEN_FULLMUTEX = 0x10000;
    public const int INTEGER = 1, FLOAT = 2, TEXT = 3, BLOB = 4, NULL = 5;
    public static readonly nint TRANSIENT = -1;

    [DllImport(Lib)] public static extern int sqlite3_open_v2(byte* filename, out nint db, int flags, nint vfs);
    [DllImport(Lib)] public static extern int sqlite3_close_v2(nint db);
    [DllImport(Lib)] public static extern int sqlite3_prepare_v2(nint db, byte* sql, int nByte, out nint stmt, nint tail);
    [DllImport(Lib)] public static extern int sqlite3_step(nint stmt);
    [DllImport(Lib)] public static extern int sqlite3_reset(nint stmt);
    [DllImport(Lib)] public static extern int sqlite3_clear_bindings(nint stmt);
    [DllImport(Lib)] public static extern int sqlite3_finalize(nint stmt);
    [DllImport(Lib)] public static extern int sqlite3_bind_text(nint stmt, int i, byte* v, int n, nint destructor);
    [DllImport(Lib)] public static extern int sqlite3_bind_int64(nint stmt, int i, long v);
    [DllImport(Lib)] public static extern int sqlite3_bind_double(nint stmt, int i, double v);
    [DllImport(Lib)] public static extern int sqlite3_bind_null(nint stmt, int i);
    [DllImport(Lib)] public static extern int sqlite3_column_count(nint stmt);
    [DllImport(Lib)] public static extern nint sqlite3_column_name(nint stmt, int i);
    [DllImport(Lib)] public static extern int sqlite3_column_type(nint stmt, int i);
    [DllImport(Lib)] public static extern long sqlite3_column_int64(nint stmt, int i);
    [DllImport(Lib)] public static extern double sqlite3_column_double(nint stmt, int i);
    [DllImport(Lib)] public static extern byte* sqlite3_column_text(nint stmt, int i);
    [DllImport(Lib)] public static extern int sqlite3_column_bytes(nint stmt, int i);
    [DllImport(Lib)] public static extern nint sqlite3_errmsg(nint db);
    [DllImport(Lib)] public static extern nint sqlite3_libversion();
}

public sealed class SqliteException(string message) : Exception(message);

public sealed unsafe class SqliteDb : IDisposable
{
    private nint _db;

    public SqliteDb(string path)
    {
        var p = Encoding.UTF8.GetBytes(path + "\0");
        fixed (byte* pp = p)
        {
            var rc = Native.sqlite3_open_v2(pp, out _db, Native.OPEN_READWRITE | Native.OPEN_CREATE | Native.OPEN_FULLMUTEX, 0);
            if (rc != Native.OK) throw new SqliteException($"Cannot open {path}: {Error()}");
        }
        // the desktop app and a scheduled scan may use the database at the same moment: wait for each other instead of failing
        Exec("PRAGMA busy_timeout=15000; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; PRAGMA mmap_size=268435456;");
    }

    public static string Version => Marshal.PtrToStringUTF8(Native.sqlite3_libversion()) ?? "?";

    private string Error() => Marshal.PtrToStringUTF8(Native.sqlite3_errmsg(_db)) ?? "unknown error";

    public void Exec(string sql)
    {
        foreach (var part in Split(sql))
        {
            using var s = Prepare(part);
            while (s.Step()) { }
        }
    }

    private static IEnumerable<string> Split(string sql) =>
        sql.Split(';').Select(x => x.Trim()).Where(x => x.Length > 0);

    public Statement Prepare(string sql)
    {
        var b = Encoding.UTF8.GetBytes(sql);
        fixed (byte* pb = b)
        {
            var rc = Native.sqlite3_prepare_v2(_db, pb, b.Length, out var stmt, 0);
            if (rc != Native.OK) throw new SqliteException($"{Error()} in: {sql}");
            return new Statement(this, stmt);
        }
    }

    public void InTransaction(Action a)
    {
        Exec("BEGIN IMMEDIATE");
        try { a(); Exec("COMMIT"); }
        catch { Exec("ROLLBACK"); throw; }
    }

    public void Dispose()
    {
        if (_db != 0) { Native.sqlite3_close_v2(_db); _db = 0; }
    }

    public sealed class Statement : IDisposable
    {
        private readonly SqliteDb _db;
        private nint _s;
        internal Statement(SqliteDb db, nint s) { _db = db; _s = s; }

        public Statement Bind(int i, object? v)
        {
            int rc;
            switch (v)
            {
                case null: rc = Native.sqlite3_bind_null(_s, i); break;
                case string str:
                    var max = Encoding.UTF8.GetMaxByteCount(str.Length);
                    if (max <= 1024)
                    {
                        // SQLITE_TRANSIENT copies the bytes, so a stack buffer is safe and saves one array per text column
                        var sb = stackalloc byte[max];
                        var n = Encoding.UTF8.GetBytes(str, new Span<byte>(sb, max));
                        rc = Native.sqlite3_bind_text(_s, i, sb, n, Native.TRANSIENT);
                    }
                    else
                    {
                        var b = Encoding.UTF8.GetBytes(str);
                        fixed (byte* pb = b) rc = Native.sqlite3_bind_text(_s, i, pb, b.Length, Native.TRANSIENT);
                    }
                    break;
                case bool x: rc = Native.sqlite3_bind_int64(_s, i, x ? 1 : 0); break;
                case int x: rc = Native.sqlite3_bind_int64(_s, i, x); break;
                case long x: rc = Native.sqlite3_bind_int64(_s, i, x); break;
                case ulong x: rc = Native.sqlite3_bind_int64(_s, i, unchecked((long)x)); break;
                case uint x: rc = Native.sqlite3_bind_int64(_s, i, x); break;
                case double x: rc = Native.sqlite3_bind_double(_s, i, x); break;
                default: return Bind(i, v.ToString());
            }
            if (rc != Native.OK) throw new SqliteException($"bind {i}: {_db.Error()}");
            return this;
        }

        public Statement BindAll(params object?[] values)
        {
            for (var i = 0; i < values.Length; i++) Bind(i + 1, values[i]);
            return this;
        }

        public bool Step()
        {
            var rc = Native.sqlite3_step(_s);
            if (rc == Native.ROW) return true;
            if (rc == Native.DONE) return false;
            throw new SqliteException(_db.Error());
        }

        public void Reset() { Native.sqlite3_reset(_s); Native.sqlite3_clear_bindings(_s); }

        public int Columns => Native.sqlite3_column_count(_s);
        public string Name(int i) => Marshal.PtrToStringUTF8(Native.sqlite3_column_name(_s, i)) ?? "";

        public object? Value(int i) => Native.sqlite3_column_type(_s, i) switch
        {
            Native.INTEGER => Native.sqlite3_column_int64(_s, i),
            Native.FLOAT => Native.sqlite3_column_double(_s, i),
            Native.NULL => null,
            _ => Text(i)
        };

        public string? Text(int i)
        {
            var p = Native.sqlite3_column_text(_s, i);
            if (p == null) return null;
            return Encoding.UTF8.GetString(p, Native.sqlite3_column_bytes(_s, i));
        }

        /// <summary>Text through a pool: hundreds of thousands of rows repeat the same parent folders and set hashes.</summary>
        public string? Text(int i, Dictionary<int, List<string>> pool)
        {
            var p = Native.sqlite3_column_text(_s, i);
            if (p == null) return null;
            var n = Native.sqlite3_column_bytes(_s, i);
            if (n > 96) return Encoding.UTF8.GetString(p, n);
            var span = new ReadOnlySpan<byte>(p, n);
            var h = Fnv(span);
            if (pool.TryGetValue(h, out var bucket))
                foreach (var c in bucket) if (Utf8Equal(c, span)) return c;
            var str = Encoding.UTF8.GetString(span);
            (bucket ??= pool[h] = new List<string>(1)).Add(str);
            return str;
        }

        private static int Fnv(ReadOnlySpan<byte> b)
        {
            var h = 2166136261u;
            foreach (var x in b) h = (h ^ x) * 16777619u;
            return (int)h;
        }

        private static bool Utf8Equal(string s, ReadOnlySpan<byte> b)
        {
            if (s.Length > b.Length) return false;
            Span<byte> tmp = stackalloc byte[Encoding.UTF8.GetMaxByteCount(s.Length)];
            var n = Encoding.UTF8.GetBytes(s, tmp);
            return tmp[..n].SequenceEqual(b);
        }

        public int Type(int i) => Native.sqlite3_column_type(_s, i);
        public double Double(int i) => Native.sqlite3_column_double(_s, i);

        public long Long(int i) => Native.sqlite3_column_int64(_s, i);

        public void Dispose()
        {
            if (_s != 0) { Native.sqlite3_finalize(_s); _s = 0; }
        }
    }
}

/// <summary>Maps flat classes to tables: scalars to columns, anything else to a JSON text column.</summary>
public static class Mapper
{
    private static readonly Dictionary<Type, PropertyInfo[]> Cache = new();

    public static PropertyInfo[] Props(Type t)
    {
        lock (Cache)
        {
            if (!Cache.TryGetValue(t, out var p))
                Cache[t] = p = t.GetProperties(BindingFlags.Public | BindingFlags.Instance)
                                .Where(x => x.CanRead && x.CanWrite && x.GetCustomAttribute<System.Text.Json.Serialization.JsonIgnoreAttribute>() is null).ToArray();
            return p;
        }
    }

    public sealed record Accessor(PropertyInfo Prop, string Column, Func<object, object?> Get, Action<object, object?> Set, Type Type, Type Under, bool IsEnum)
    {
        /// <summary>For integer and bool properties (not nullable): set from an INTEGER column without boxing.</summary>
        public Action<object, long>? SetInt { get; init; }
    }
    private static readonly Dictionary<Type, Accessor[]> AccCache = new();

    /// <summary>Compiled getters and setters: reflection's GetValue/SetValue dominated bulk save and load.</summary>
    public static Accessor[] Accessors(Type t)
    {
        lock (AccCache)
        {
            if (AccCache.TryGetValue(t, out var a)) return a;
            a = Props(t).Select(p =>
            {
                var o = System.Linq.Expressions.Expression.Parameter(typeof(object));
                var v = System.Linq.Expressions.Expression.Parameter(typeof(object));
                var typed = System.Linq.Expressions.Expression.Convert(o, t);
                var get = System.Linq.Expressions.Expression.Lambda<Func<object, object?>>(
                    System.Linq.Expressions.Expression.Convert(System.Linq.Expressions.Expression.Property(typed, p), typeof(object)), o).Compile();
                var set = System.Linq.Expressions.Expression.Lambda<Action<object, object?>>(
                    System.Linq.Expressions.Expression.Assign(System.Linq.Expressions.Expression.Property(typed, p),
                        System.Linq.Expressions.Expression.Convert(v, p.PropertyType)), o, v).Compile();
                var u = Nullable.GetUnderlyingType(p.PropertyType) ?? p.PropertyType;
                Action<object, long>? setInt = null;
                var pt = p.PropertyType;
                if (pt == typeof(long) || pt == typeof(int) || pt == typeof(uint) || pt == typeof(ulong) || pt == typeof(bool) || pt == typeof(short))
                {
                    var lv = System.Linq.Expressions.Expression.Parameter(typeof(long));
                    System.Linq.Expressions.Expression conv = pt == typeof(bool)
                        ? System.Linq.Expressions.Expression.NotEqual(lv, System.Linq.Expressions.Expression.Constant(0L))
                        : System.Linq.Expressions.Expression.Convert(lv, pt);
                    setInt = System.Linq.Expressions.Expression.Lambda<Action<object, long>>(
                        System.Linq.Expressions.Expression.Assign(System.Linq.Expressions.Expression.Property(typed, p), conv), o, lv).Compile();
                }
                return new Accessor(p, Col(p.Name), get, set, p.PropertyType, u, u.IsEnum) { SetInt = setInt };
            }).ToArray();
            AccCache[t] = a;
            return a;
        }
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(Type, long), string> EnumNames = new();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(Type, string), object> EnumValues = new();
    public static string EnumName(object v) => EnumNames.GetOrAdd((v.GetType(), Convert.ToInt64(v)), _ => v.ToString()!);
    public static object EnumValue(Type t, string s) => EnumValues.GetOrAdd((t, s), k => Enum.Parse(k.Item1, k.Item2));

    public static string Col(string name) => string.Concat(name.Select((c, i) => i > 0 && char.IsUpper(c) ? "_" + char.ToLowerInvariant(c) : char.ToLowerInvariant(c).ToString()));

    private static bool IsScalar(Type t)
    {
        t = Nullable.GetUnderlyingType(t) ?? t;
        return t.IsPrimitive || t.IsEnum || t == typeof(string) || t == typeof(DateTimeOffset) || t == typeof(DateOnly) || t == typeof(decimal);
    }

    public static string SqlType(Type t)
    {
        t = Nullable.GetUnderlyingType(t) ?? t;
        if (t == typeof(bool) || t == typeof(int) || t == typeof(long) || t == typeof(uint) || t == typeof(ulong) || t == typeof(short)) return "INTEGER";
        if (t == typeof(double) || t == typeof(float)) return "REAL";
        return "TEXT";
    }

    public static string CreateTable(Type t, string table, IEnumerable<(string col, string type)>? extra = null, string? pk = null)
    {
        var cols = (extra ?? Array.Empty<(string, string)>()).Select(e => $"{e.Item1} {e.Item2}")
                   .Concat(Props(t).Select(p => $"\"{Col(p.Name)}\" {SqlType(p.PropertyType)}"));
        return $"CREATE TABLE IF NOT EXISTS {table} ({string.Join(", ", cols)}{(pk is null ? "" : $", PRIMARY KEY ({pk})")})";
    }

    public static object? ToDb(object? v)
    {
        if (v is null) return null;
        var t = v.GetType();
        if (t.IsEnum) return EnumName(v);
        if (v is DateTimeOffset d) return d.ToString("O");
        if (v is DateOnly dd) return dd.ToString("yyyy-MM-dd");
        if (IsScalar(t)) return v;
        return Vera.Core.Json.Write(v, false);
    }

    public static object? FromDb(object? v, Type t)
    {
        var u = Nullable.GetUnderlyingType(t);
        if (v is null) return u is not null || !t.IsValueType ? null : Activator.CreateInstance(t);
        var tt = u ?? t;
        if (tt == typeof(string)) return v.ToString();
        if (tt == typeof(bool)) return Convert.ToInt64(v) != 0;
        if (tt == typeof(int)) return Convert.ToInt32(v);
        if (tt == typeof(long)) return Convert.ToInt64(v);
        if (tt == typeof(uint)) return Convert.ToUInt32(v);
        if (tt == typeof(ulong)) return unchecked((ulong)Convert.ToInt64(v));
        if (tt == typeof(double)) return Convert.ToDouble(v);
        if (tt.IsEnum) return EnumValue(tt, v.ToString()!);
        if (tt == typeof(DateTimeOffset)) return DateTimeOffset.Parse(v.ToString()!, System.Globalization.CultureInfo.InvariantCulture);
        if (tt == typeof(DateOnly)) return DateOnly.Parse(v.ToString()!, System.Globalization.CultureInfo.InvariantCulture);
        return System.Text.Json.JsonSerializer.Deserialize(v.ToString()!, tt, Vera.Core.Json.Compact);
    }
}
