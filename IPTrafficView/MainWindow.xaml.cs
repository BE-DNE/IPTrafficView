using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using IPTrafficView.Helpers;
using IPTrafficView.Services;
using IPTrafficView.ViewModels;
using IPTrafficView.Views;
using Microsoft.Win32;

namespace IPTrafficView;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly AppSettings _settings;
    private readonly CommandLineOptions _options;

    public MainWindow() : this(CommandLineOptions.None) { }

    public MainWindow(CommandLineOptions options)
    {
        InitializeComponent();
        _options = options;
        _settings = AppSettings.Load();
        _vm = new MainViewModel(_settings)
        {
            AskExportPath = AskExportPath,
            ShowError = msg => MessageBox.Show(this, msg, "IPTrafficView", MessageBoxButton.OK, MessageBoxImage.Warning),
            RequestClose = Close
        };
        _vm.AskSchedule = s =>
        {
            var dlg = new ScheduleWindow(s) { Owner = this };
            return dlg.ShowDialog() == true ? dlg.Result : null;
        };
        _vm.Inspector.ShowError = _vm.ShowError;
        _vm.Inspector.AskPcapPath = AskPcapPath;
        DataContext = _vm;

        RestorePlacement();
        if (options.Minimized) WindowState = WindowState.Minimized;

        Loaded += OnLoaded;
        PreviewMouseWheel += OnPreviewMouseWheel;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        // A saved position may be on a monitor that is gone or has a different resolution now.
        MonitorHelper.EnsureFitsOnMonitor(this);

        if (!EtwTrafficCapture.IsElevated)
            _vm.ShowError?.Invoke("IPTrafficView is not running as administrator. Capturing will not work until it is restarted elevated.");

        _vm.ApplyCommandLine(_options);
    }

    /// <summary>
    /// Called by WPF (per-monitor V2 DPI awareness) when the window moves to a monitor with a
    /// different DPI. WPF already rescales the content; here we make sure the window still fits
    /// on the (possibly smaller / lower resolution) target monitor.
    /// </summary>
    protected override void OnDpiChanged(DpiScale oldDpi, DpiScale newDpi)
    {
        base.OnDpiChanged(oldDpi, newDpi);
        Dispatcher.BeginInvoke(() => MonitorHelper.EnsureFitsOnMonitor(this),
            System.Windows.Threading.DispatcherPriority.Background);
    }

    private void OnPreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (Keyboard.Modifiers != ModifierKeys.Control) return;
        _vm.Zoom += e.Delta > 0 ? 0.1 : -0.1;
        e.Handled = true;
    }

    private string? AskExportPath(string defaultName)
    {
        var dlg = new SaveFileDialog
        {
            Title = "Export capture to Excel",
            Filter = "Excel workbook (*.xlsx)|*.xlsx",
            FileName = defaultName,
            DefaultExt = ".xlsx",
            AddExtension = true,
            InitialDirectory = Directory.Exists(_settings.LastExportFolder)
                ? _settings.LastExportFolder
                : Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
        };
        return dlg.ShowDialog(this) == true ? dlg.FileName : null;
    }

    private string? AskPcapPath(string defaultName)
    {
        var dlg = new SaveFileDialog
        {
            Title = "Save packets for Wireshark",
            Filter = "libpcap capture (*.pcap)|*.pcap",
            FileName = defaultName,
            DefaultExt = ".pcap",
            AddExtension = true,
            InitialDirectory = Directory.Exists(_settings.LastExportFolder)
                ? _settings.LastExportFolder
                : Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
        };
        return dlg.ShowDialog(this) == true ? dlg.FileName : null;
    }

    private void Tree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e) =>
        _vm.SelectedNode = e.NewValue as TreeNodeBase;

    private static object? MenuTarget(object sender) => (sender as FrameworkElement)?.DataContext;

    private void FilterPid_Click(object sender, RoutedEventArgs e) =>
        _vm.FilterOnPidCommand.Execute(MenuTarget(sender));

    private void FilterRemote_Click(object sender, RoutedEventArgs e)
    {
        if (MenuTarget(sender) is EndpointNode ep) _vm.FilterOnEndpointCommand.Execute(ep);
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        string? text = MenuTarget(sender) switch
        {
            ProcessNode p => $"{p.Name}\tPID {p.Pid}\t{p.Summary}",
            ProtocolNode pr => $"{pr.Parent.Name}\tPID {pr.Parent.Pid}\t{pr.Protocol}\t{pr.Summary}",
            EndpointNode ep => $"{ep.ProcessName}\tPID {ep.Pid}\t{ep.Protocol}\t{ep.LocalEndpoint}\t{ep.RemoteEndpoint}\t{ep.RemoteEndpointNumeric}\t{ep.Summary}",
            _ => null
        };
        if (text != null)
        {
            try { Clipboard.SetText(text); } catch { /* clipboard busy */ }
        }
    }

    // ---- window placement ----------------------------------------------------------------

    private void RestorePlacement()
    {
        if (_settings.WindowWidth is double w && _settings.WindowHeight is double h && w > 200 && h > 150)
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            Width = w;
            Height = h;
            Left = _settings.WindowLeft ?? Left;
            Top = _settings.WindowTop ?? Top;
            // Make sure the saved position intersects the current virtual screen.
            var virtualScreen = new Rect(SystemParameters.VirtualScreenLeft, SystemParameters.VirtualScreenTop,
                SystemParameters.VirtualScreenWidth, SystemParameters.VirtualScreenHeight);
            if (!virtualScreen.IntersectsWith(new Rect(Left, Top, Width, Height)))
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }
        if (_settings.WindowMaximized) WindowState = WindowState.Maximized;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_vm.IsCapturing && !_options.ExitAfterExport)
        {
            var answer = MessageBox.Show(this, "A capture is running. Stop it and exit?", "IPTrafficView",
                MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (answer != MessageBoxResult.Yes)
            {
                e.Cancel = true;
                return;
            }
        }

        var bounds = WindowState == WindowState.Normal ? new Rect(Left, Top, ActualWidth, ActualHeight) : RestoreBounds;
        if (!bounds.IsEmpty)
        {
            _settings.WindowLeft = bounds.Left;
            _settings.WindowTop = bounds.Top;
            _settings.WindowWidth = bounds.Width;
            _settings.WindowHeight = bounds.Height;
        }
        _settings.WindowMaximized = WindowState == WindowState.Maximized;
        _settings.Save();
        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        _vm.Dispose();
        base.OnClosed(e);
    }
}
