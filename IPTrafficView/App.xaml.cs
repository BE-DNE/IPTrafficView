using System.IO;
using System.Windows;
using System.Windows.Threading;
using IPTrafficView.Services;
using IPTrafficView.ViewModels;

namespace IPTrafficView;

/// <summary>
/// Command line (for Windows Task Scheduler / unattended servers):
///   IPTrafficView.exe --start [--duration &lt;minutes&gt;] [--export &lt;folder&gt;] [--exit] [--minimized]
/// </summary>
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, ex) => Log(ex.ExceptionObject as Exception);

        CommandLineOptions options;
        try
        {
            options = ParseArgs(e.Args);
        }
        catch (ArgumentException ex)
        {
            MessageBox.Show(ex.Message + Environment.NewLine + Environment.NewLine + Usage, "IPTrafficView",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            Shutdown(1);
            return;
        }

        var window = new MainWindow(options);
        MainWindow = window;
        window.Show();
    }

    private const string Usage =
        "Usage: IPTrafficView.exe [--start] [--duration <minutes>] [--export <folder>] [--exit] [--minimized]";

    private static CommandLineOptions ParseArgs(string[] args)
    {
        bool start = false, exit = false, minimized = false;
        int? duration = null;
        string? export = null;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i].ToLowerInvariant().TrimStart('-', '/');
            switch (a)
            {
                case "start": start = true; break;
                case "exit": exit = true; break;
                case "minimized": minimized = true; break;
                case "duration":
                    if (i + 1 >= args.Length || !int.TryParse(args[++i], out var d) || d <= 0)
                        throw new ArgumentException("--duration needs a positive number of minutes.");
                    duration = d;
                    break;
                case "export":
                    if (i + 1 >= args.Length) throw new ArgumentException("--export needs a folder.");
                    export = args[++i];
                    break;
                case "?":
                case "h":
                case "help":
                    throw new ArgumentException("IPTrafficView command line options.");
                default:
                    throw new ArgumentException($"Unknown option '{args[i]}'.");
            }
        }
        if (exit && (!start || duration == null))
            throw new ArgumentException("--exit requires --start and --duration.");
        return new CommandLineOptions(start, duration, export, exit, minimized);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Log(e.Exception);
        MessageBox.Show(e.Exception.Message, "IPTrafficView - unexpected error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    private static void Log(Exception? ex)
    {
        if (ex == null) return;
        try
        {
            Directory.CreateDirectory(AppSettings.Folder);
            File.AppendAllText(Path.Combine(AppSettings.Folder, "error.log"),
                $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {ex}{Environment.NewLine}");
        }
        catch
        {
            // ignore
        }
    }
}
