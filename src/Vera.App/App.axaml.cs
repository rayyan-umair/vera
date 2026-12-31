using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using Vera.App.ViewModels;
using Vera.App.Views;

namespace Vera.App;

public sealed class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            // a .db argument, else the database chosen in setup, else the per-user default
            var db = desktop.Args?.FirstOrDefault(a => a.EndsWith(".db"))
                     ?? (Vera.Setup.VeraSettings.TryFind(null)?.Storage.Database is { Length: > 0 } s ? s : null)
                     ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VERA", "vera.db");
            Directory.CreateDirectory(Path.GetDirectoryName(db)!);
            ShellViewModel vm;
            try { vm = new ShellViewModel(db); }
            catch (Exception ex) { AppErrors.Log(ex, $"opening {db}"); throw; }
            desktop.MainWindow = new MainWindow { DataContext = vm };
            if (desktop.Args?.Contains("--self-test") == true) SelfTest(desktop, vm);
        }
        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>
    /// VERA scan.db --self-test: opens every page, asks every example question, selects a finding, switches the theme and closes.
    /// The exit code is 0 when nothing went wrong. Mistakes in a page's markup only show when the page is drawn, so CI runs this.
    /// </summary>
    private static void SelfTest(IClassicDesktopStyleApplicationLifetime desktop, ShellViewModel vm)
    {
        var problems = 0;
        AppErrors.Reported += _ => problems++;
        var steps = new Queue<Action>();
        foreach (var section in vm.Sections) steps.Enqueue(() => vm.Current = section);
        steps.Enqueue(() => { foreach (var q in vm.Asker.Examples.ToList()) vm.Asker.Ask(q); });
        steps.Enqueue(() => { var f = vm.Sections.OfType<FindingsVm>().First(); vm.Current = f; f.Selected = f.Rows.FirstOrDefault(); if (f.Rows.Count == 0) problems++; });
        steps.Enqueue(() => vm.Dark = !vm.Dark);
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
        timer.Tick += (_, _) =>
        {
            if (steps.TryDequeue(out var step)) { AppErrors.Guard("Self-test", step); return; }
            timer.Stop();
            Console.WriteLine(problems == 0 ? "self-test passed" : $"self-test: {problems} problem(s), see {AppErrors.LogPath}");
            desktop.Shutdown(problems == 0 ? 0 : 1);
        };
        timer.Start();
    }
}

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // the database and evidence packs describe the whole system's security: owner-only from the moment they exist
        if (OperatingSystem.IsLinux()) Vera.Collect.Linux.Native.umask(0x3F);
        // anything that still escapes is written down before the process ends
        AppDomain.CurrentDomain.UnhandledException += (_, e) => { if (e.ExceptionObject is Exception ex) AppErrors.Log(ex, "unhandled"); };
        TaskScheduler.UnobservedTaskException += (_, e) => { AppErrors.Log(e.Exception, "background task"); e.SetObserved(); };
        // over SSH there is no screen: say so plainly instead of crashing in the windowing layer
        if (OperatingSystem.IsLinux() && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY")) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY")))
        {
            Console.Error.WriteLine("The VERA desktop app needs a graphical session (no DISPLAY or WAYLAND_DISPLAY here, for example over SSH).");
            Console.Error.WriteLine("Start it from the desktop, or use the command-line program: cli/vera findings, cli/vera ask \"who can become root\".");
            return 1;
        }
        try { return AppBuilder.Configure<App>().UsePlatformDetect().LogToTrace().StartWithClassicDesktopLifetime(args); }
        catch (Exception ex) { AppErrors.Log(ex, "VERA desktop"); throw; }
    }
}
