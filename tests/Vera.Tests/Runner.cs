using System.Diagnostics;
using System.Reflection;

namespace Vera.Tests;

[AttributeUsage(AttributeTargets.Method)] public sealed class TestAttribute(string? requires = null) : Attribute { public string? Requires { get; } = requires; }

public sealed class SkipException(string why) : Exception(why);

public static class Assert
{
    public static void True(bool c, string what = "expected true") { if (!c) throw new Exception(what); }
    public static void False(bool c, string what = "expected false") { if (c) throw new Exception(what); }
    public static void Equal<T>(T expected, T actual, string? what = null)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual)) throw new Exception($"{what ?? "values differ"}: expected «{expected}», got «{actual}»");
    }
    public static void Contains(string needle, string hay) { if (!hay.Contains(needle)) throw new Exception($"expected «{hay}» to contain «{needle}»"); }
    public static T Throws<T>(Action a) where T : Exception
    {
        try { a(); } catch (T e) { return e; }
        throw new Exception($"expected {typeof(T).Name}");
    }
    public static void SetEqual(IEnumerable<string> expected, IEnumerable<string> actual, string what)
    {
        var e = expected.ToHashSet(); var a = actual.ToHashSet();
        var missing = e.Except(a).ToList(); var extra = a.Except(e).ToList();
        if (missing.Count + extra.Count > 0)
            throw new Exception($"{what}: missing [{string.Join(", ", missing)}] unexpected [{string.Join(", ", extra)}]");
    }
}

public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length == 2 && args[0] == "--collect-as-user")
        {
            // helper for LinuxLabTests: a non-root collection of the lab, written as JSON
            var d = new Vera.Collect.Linux.LinuxCollector(new Vera.Collect.Linux.LinuxCollectOptions { Roots = new() { "/srv", "/etc", "/home" }, Include = new(), CollectTimeline = false, Exclude = new() { "/home/claude/**" } }).Collect();
            File.WriteAllText(args[1], Vera.Core.Json.Write(d, false));
            return 0;
        }
        // every test file goes under one folder that is removed at the end: leftovers with odd owners used to show up in later lab scans
        var temp = Path.Combine(Path.GetTempPath(), "vera-tests-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(temp);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, (UnixFileMode)0b111_101_101);
        foreach (var v in new[] { "TMPDIR", "TMP", "TEMP" }) Environment.SetEnvironmentVariable(v, temp);
        try { return RunAll(args); }
        finally { try { Directory.Delete(temp, true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Console.WriteLine($"left behind: {temp}"); } }
    }

    private static int RunAll(string[] args)
    {
        var filter = args.FirstOrDefault(a => !a.StartsWith("--"));
        var tests = typeof(Program).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static).Where(m => m.GetCustomAttribute<TestAttribute>() is not null).Select(m => (t, m)))
            .Where(x => filter is null || $"{x.t.Name}.{x.m.Name}".Contains(filter, StringComparison.OrdinalIgnoreCase))
            .OrderBy(x => x.t.Name).ThenBy(x => x.m.MetadataToken).ToList();
        int pass = 0, fail = 0, skip = 0;
        var total = Stopwatch.StartNew();
        string? group = null;
        foreach (var (t, m) in tests)
        {
            if (group != t.Name) { group = t.Name; Console.WriteLine($"\n\u001b[1m{t.Name}\u001b[0m"); }
            var sw = Stopwatch.StartNew();
            try
            {
                var req = m.GetCustomAttribute<TestAttribute>()!.Requires;
                if (req == "linux-root" && !(OperatingSystem.IsLinux() && Environment.UserName == "root")) throw new SkipException("needs root on Linux");
                if (req == "windows" && !OperatingSystem.IsWindows()) throw new SkipException("needs Windows");
                // the lab seeds root-only folders, sudoers and audit rules: a normal user's scan cannot see what it checks
                if (req == "lab" && !(OperatingSystem.IsLinux() && Environment.UserName == "root")) throw new SkipException("needs root on Linux and the seeded lab");
                if (req == "lab" && !File.Exists("/srv/vera-lab-classification.csv")) throw new SkipException("needs the Linux lab (lab/linux/seed-lab.sh)");
                var r = m.Invoke(null, null);
                if (r is Task task) task.GetAwaiter().GetResult();
                pass++;
                Console.WriteLine($"  \u001b[38;2;18;128;92m✓\u001b[0m {m.Name} \u001b[2m{sw.ElapsedMilliseconds} ms\u001b[0m");
            }
            catch (Exception e) when ((e is TargetInvocationException ti ? ti.InnerException : e) is SkipException s)
            {
                skip++;
                Console.WriteLine($"  \u001b[2m- {m.Name} (skipped: {s.Message})\u001b[0m");
            }
            catch (Exception e)
            {
                fail++;
                var inner = e is TargetInvocationException ti2 ? ti2.InnerException! : e;
                Console.WriteLine($"  \u001b[38;2;185;58;38m✗ {m.Name}\u001b[0m\n      {inner.Message}\n{string.Join("\n", (inner.StackTrace ?? "").Split('\n').Take(3).Select(l => "      " + l.Trim()))}");
            }
        }
        Console.WriteLine($"\n{pass} passed, {fail} failed, {skip} skipped in {total.Elapsed.TotalSeconds:N1}s");
        return fail == 0 ? 0 : 1;
    }
}
