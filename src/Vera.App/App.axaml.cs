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
            desktop.MainWindow = new MainWindow { DataContext = new ShellViewModel(db) };
        }
        base.OnFrameworkInitializationCompleted();
    }
}

public static class Program
{
    [STAThread]
    public static void Main(string[] args) =>
        AppBuilder.Configure<App>().UsePlatformDetect().LogToTrace().StartWithClassicDesktopLifetime(args);
}
