using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using Avalonia.Threading;
using Vera.App.ViewModels;

namespace Vera.App.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        AvaloniaXamlLoader.Load(this);
        // a screen smaller than the default size (a small VM console, a laptop at 150 %): open maximised instead of off-screen
        Opened += (_, _) =>
        {
            try
            {
                if (Screens.Primary is { } sc && (Width > sc.WorkingArea.Width / sc.Scaling || Height > sc.WorkingArea.Height / sc.Scaling))
                    WindowState = WindowState.Maximized;
            }
            catch (Exception ex) { AppErrors.Log(ex, "fitting the window to the screen"); }
        };
        // Ctrl+K (Cmd+K on macOS) or "/" puts the cursor in the ask bar from anywhere
        AddHandler(KeyDownEvent, (_, e) =>
        {
            var mod = OperatingSystem.IsMacOS() ? KeyModifiers.Meta : KeyModifiers.Control;
            var typing = FocusManager?.GetFocusedElement() is TextBox;
            if ((e.Key == Key.K && e.KeyModifiers.HasFlag(mod)) || (e.Key == Key.Oem2 && !typing && e.KeyModifiers == KeyModifiers.None))
            {
                this.FindControl<TextBox>("AskBar")?.Focus();
                e.Handled = true;
            }
        }, Avalonia.Interactivity.RoutingStrategies.Tunnel);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (DataContext is not ShellViewModel vm) return;
        vm.Dark = Application.Current?.ActualThemeVariant == ThemeVariant.Dark;
        vm.ThemeChanged += dark => { if (Application.Current is { } app) app.RequestedThemeVariant = dark ? ThemeVariant.Dark : ThemeVariant.Light; };
        // new answers scroll into view once laid out
        vm.Asker.Answered += _ => Dispatcher.UIThread.Post(() =>
        {
            foreach (var sv in this.GetVisualDescendantsOfType<ScrollViewer>())
                if (sv.Name == "AskScroll") sv.ScrollToEnd();
        }, DispatcherPriority.Background);
    }
}

internal static class VisualExtensions
{
    public static IEnumerable<T> GetVisualDescendantsOfType<T>(this Avalonia.Visual v) where T : Avalonia.Visual =>
        Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(v).OfType<T>();
}
