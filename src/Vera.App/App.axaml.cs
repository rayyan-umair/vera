using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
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
        }
        base.OnFrameworkInitializationCompleted();
    }
}

public static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        // anything that still escapes is written down before the process ends
        AppDomain.CurrentDomain.UnhandledException += (_, e) => { if (e.ExceptionObject is Exception ex) AppErrors.Log(ex, "unhandled"); };
        TaskScheduler.UnobservedTaskException += (_, e) => { AppErrors.Log(e.Exception, "background task"); e.SetObserved(); };
        // over SSH there is no screen: say so plainly instead of crashing in the windowing layer
        if (OperatingSystem.IsLinux() && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY")) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY")))
        {
            Console.Error.WriteLine("The VERA desktop app needs a graphical session (no DISPLAY or WAYLAND_DISPLAY here, for example over SSH).");
            Console.Error.WriteLine("Start it from the desktop, or use the command-line program: cli/vera findings, cli/vera ask \"who can become root\".");
            Environment.Exit(1);
        }
        try { AppBuilder.Configure<App>().UsePlatformDetect().LogToTrace().StartWithClassicDesktopLifetime(args); }
        catch (Exception ex) { AppErrors.Log(ex, "VERA desktop"); throw; }
    }
}
