using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using IPTrafficView.Helpers;
using IPTrafficView.Models;
using IPTrafficView.Services;

namespace IPTrafficView.ViewModels;

public sealed record CommandLineOptions(bool Start, int? DurationMinutes, string? ExportFolder, bool ExitAfterExport, bool Minimized)
{
    public static readonly CommandLineOptions None = new(false, null, null, false, false);
}

public sealed class MainViewModel : ObservableObject, IDisposable
{
    public static readonly string[] ProtocolChoices = ["All", "TCP", "UDP", "Other"];

    private readonly TrafficStore _store = new();
    private readonly PacketStore _packets;
    private readonly ProcessNameCache _names = new();
    private readonly HostNameResolver _resolver = new();
    private readonly CaptureScheduler _scheduler = new();
    private readonly DispatcherTimer _refreshTimer;
    private readonly DispatcherTimer _scheduleTimer;
    private readonly Dictionary<int, ProcessNode> _processIndex = [];

    private EtwTrafficCapture? _etw;
    private RawSocketCapture? _raw;
    private int _generation;

    private bool _isCapturing;
    private bool _isExporting;
    private bool _startedBySchedule;
    private DateTime? _captureStart, _captureStop;
    private TreeNodeBase? _selectedNode;
    private string _statusText = "Ready. Press Start to capture.";
    private string _totalsText = "";
    private string _durationText = "";
    private string _scheduleText = "";
    private string _filterEndpoint = "";
    private string _filterProtocol = "All";
    private string _filterProcess = "";

    // Command line (unattended) options
    private DateTime? _cliStopAt;
    private string? _cliExportFolder;
    private bool _cliExitAfterExport;

    public MainViewModel(AppSettings settings)
    {
        Settings = settings;
        _packets = new PacketStore(Math.Max(1000, settings.PacketBufferPackets), Math.Max(16, settings.PacketBufferMB) * 1024L * 1024);
        Inspector = new PacketInspectorViewModel(_packets, settings);
        _resolver.Enabled = settings.ResolveHostNames;
        _scheduler.Settings = settings.Schedule;

        StartCommand = new RelayCommand(() => StartCapture(false), () => !IsCapturing);
        StopCommand = new RelayCommand(() => _ = StopCaptureAsync(), () => IsCapturing);
        ClearCommand = new RelayCommand(ClearCapture);
        ExportCommand = new RelayCommand(() => _ = ExportInteractiveAsync(), () => !_isExporting);
        ScheduleCommand = new RelayCommand(EditSchedule);
        ClearFiltersCommand = new RelayCommand(ClearFilters);
        FilterOnPidCommand = new RelayCommand(p => { if (p is TreeNodeBase n) FilterOnPid(n); });
        FilterOnEndpointCommand = new RelayCommand(p => { if (p is EndpointNode e) FilterEndpoint = e.RemoteAddress; });
        ExpandAllCommand = new RelayCommand(() => SetExpanded(true));
        CollapseAllCommand = new RelayCommand(() => SetExpanded(false));
        ZoomInCommand = new RelayCommand(() => Zoom += 0.1);
        ZoomOutCommand = new RelayCommand(() => Zoom -= 0.1);
        ZoomResetCommand = new RelayCommand(() => Zoom = 1.0);

        _refreshTimer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => Refresh(), Dispatcher.CurrentDispatcher);
        _scheduleTimer = new DispatcherTimer(TimeSpan.FromSeconds(5), DispatcherPriority.Normal, (_, _) => OnScheduleTick(), Dispatcher.CurrentDispatcher);
        _refreshTimer.Start();
        _scheduleTimer.Start();
        ScheduleText = _scheduler.Describe(DateTime.Now);
    }

    // ---------------------------------------------------------------------------------------
    // View hooks (set by MainWindow)
    // ---------------------------------------------------------------------------------------
    public Func<string, string?>? AskExportPath { get; set; }
    public Func<ScheduleSettings, ScheduleSettings?>? AskSchedule { get; set; }
    public Action<string>? ShowError { get; set; }
    public Action? RequestClose { get; set; }

    // ---------------------------------------------------------------------------------------
    // Bindable state
    // ---------------------------------------------------------------------------------------
    public AppSettings Settings { get; }

    /// <summary>Packet list, decoded headers, hex view and encryption details of the selected traffic.</summary>
    public PacketInspectorViewModel Inspector { get; }
    public ObservableCollection<ProcessNode> Processes { get; } = [];
    public ObservableCollection<EndpointNode> DetailRows { get; } = [];
    public string[] ProtocolOptions => ProtocolChoices;

    public ICommand StartCommand { get; }
    public ICommand StopCommand { get; }
    public ICommand ClearCommand { get; }
    public ICommand ExportCommand { get; }
    public ICommand ScheduleCommand { get; }
    public ICommand ClearFiltersCommand { get; }
    public ICommand FilterOnPidCommand { get; }
    public ICommand FilterOnEndpointCommand { get; }
    public ICommand ExpandAllCommand { get; }
    public ICommand CollapseAllCommand { get; }
    public ICommand ZoomInCommand { get; }
    public ICommand ZoomOutCommand { get; }
    public ICommand ZoomResetCommand { get; }

    public bool IsCapturing
    {
        get => _isCapturing;
        private set
        {
            if (Set(ref _isCapturing, value))
            {
                OnPropertyChanged(nameof(CaptureStateText));
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public string CaptureStateText => IsCapturing ? (_startedBySchedule ? "● Capturing (scheduled)" : "● Capturing") : "■ Stopped";

    public string StatusText { get => _statusText; private set => Set(ref _statusText, value); }
    public string TotalsText { get => _totalsText; private set => Set(ref _totalsText, value); }
    public string DurationText { get => _durationText; private set => Set(ref _durationText, value); }
    public string ScheduleText { get => _scheduleText; private set => Set(ref _scheduleText, value); }

    public bool ResolveHostNames
    {
        get => Settings.ResolveHostNames;
        set
        {
            if (Settings.ResolveHostNames == value) return;
            Settings.ResolveHostNames = value;
            _resolver.Enabled = value;
            OnPropertyChanged();
            Refresh();
        }
    }

    public bool CaptureOtherProtocols
    {
        get => Settings.CaptureOtherProtocols;
        set
        {
            if (Settings.CaptureOtherProtocols == value) return;
            Settings.CaptureOtherProtocols = value;
            OnPropertyChanged();
            UpdateRawCapture();
        }
    }

    public bool CapturePacketContents
    {
        get => Settings.CapturePacketContents;
        set
        {
            if (Settings.CapturePacketContents == value) return;
            Settings.CapturePacketContents = value;
            OnPropertyChanged();
            UpdateRawCapture();
        }
    }

    /// <summary>The raw socket serves both "other protocols" and packet contents: run it while either is wanted.</summary>
    private void UpdateRawCapture()
    {
        if (_raw != null)
        {
            _raw.RecordOtherProtocols = Settings.CaptureOtherProtocols;
            _raw.StorePackets = Settings.CapturePacketContents;
        }
        if (!IsCapturing) return;
        if (Settings.CaptureOtherProtocols || Settings.CapturePacketContents) StartRawCapture();
        else { _raw?.Dispose(); _raw = null; }
    }

    public bool SortByTraffic
    {
        get => Settings.SortByTraffic;
        set { if (Settings.SortByTraffic != value) { Settings.SortByTraffic = value; OnPropertyChanged(); Refresh(); } }
    }

    public double Zoom
    {
        get => Settings.Zoom;
        set
        {
            value = Math.Round(Math.Clamp(value, 0.6, 2.5), 2);
            if (Math.Abs(Settings.Zoom - value) < 0.001) return;
            Settings.Zoom = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(ZoomText));
        }
    }

    public string ZoomText => $"{Zoom:P0}";

    public string FilterEndpoint { get => _filterEndpoint; set { if (Set(ref _filterEndpoint, value)) Refresh(); } }
    public string FilterProtocol { get => _filterProtocol; set { if (Set(ref _filterProtocol, value ?? "All")) Refresh(); } }
    public string FilterProcess { get => _filterProcess; set { if (Set(ref _filterProcess, value)) Refresh(); } }

    public TreeNodeBase? SelectedNode
    {
        get => _selectedNode;
        set
        {
            if (!Set(ref _selectedNode, value)) return;
            SyncDetailRows();
            UpdateInspectorScope(reset: true);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Capture
    // ---------------------------------------------------------------------------------------
    public bool StartCapture(bool bySchedule)
    {
        if (IsCapturing) return true;
        try
        {
            if (bySchedule && Settings.Schedule.ClearOnStart)
                ClearCapture();

            _etw = new EtwTrafficCapture(_store, _names);
            _etw.Error += msg => OnUi(() => { StatusText = msg; _ = StopCaptureAsync(); });
            _etw.Start();

            if (Settings.CaptureOtherProtocols || Settings.CapturePacketContents)
                StartRawCapture();

            _startedBySchedule = bySchedule;
            _captureStart = DateTime.Now;
            _captureStop = null;
            IsCapturing = true;
            OnPropertyChanged(nameof(CaptureStateText));
            StatusText = bySchedule ? $"Scheduled capture started at {DateTime.Now:T}." : $"Capture started at {DateTime.Now:T}.";
            return true;
        }
        catch (Exception ex)
        {
            _etw?.Dispose(); _etw = null;
            _raw?.Dispose(); _raw = null;
            StatusText = "Could not start capture: " + ex.Message;
            if (!bySchedule) ShowError?.Invoke(StatusText);
            return false;
        }
    }

    private void StartRawCapture()
    {
        if (_raw != null) return;
        _raw = new RawSocketCapture(_store, _packets)
        {
            RecordOtherProtocols = Settings.CaptureOtherProtocols,
            StorePackets = Settings.CapturePacketContents
        };
        _raw.Error += msg => OnUi(() => StatusText = msg);
        _raw.Start();
    }

    /// <summary>Stops the capture; exports automatically when the stop came from the schedule or the command line.</summary>
    public async Task StopCaptureAsync(bool bySchedule = false)
    {
        if (!IsCapturing) return;

        _etw?.Dispose(); _etw = null;
        _raw?.Dispose(); _raw = null;
        _captureStop = DateTime.Now;
        IsCapturing = false;
        Refresh();
        StatusText = $"Capture stopped at {DateTime.Now:T}.";

        string? autoFolder = null;
        if (_cliExportFolder != null) autoFolder = _cliExportFolder;
        else if (bySchedule && Settings.Schedule.AutoExportOnStop) autoFolder = Settings.Schedule.ExportFolder;

        _startedBySchedule = false;
        _cliStopAt = null;

        if (autoFolder != null)
        {
            var file = Path.Combine(autoFolder, DefaultFileName());
            await ExportAsync(file, applyFilter: false);
        }

        if (_cliExitAfterExport)
            RequestClose?.Invoke();
    }

    private void ClearCapture()
    {
        _store.Clear();
        _packets.Clear();
        Inspector.Clear();
        _processIndex.Clear();
        Processes.Clear();
        DetailRows.Clear();
        SelectedNode = null;
        if (IsCapturing) _captureStart = DateTime.Now;
        Refresh();
        StatusText = "Capture cleared.";
    }

    // ---------------------------------------------------------------------------------------
    // Refresh: rebuild/update the tree from the store, applying the filters
    // ---------------------------------------------------------------------------------------
    public void Refresh()
    {
        var snapshot = _store.Snapshot();
        var filter = TrafficFilter.Create(FilterEndpoint, FilterProtocol, FilterProcess);
        int gen = ++_generation;
        long totalSent = 0, totalRecv = 0;
        int shown = 0;

        foreach (var s in snapshot)
        {
            totalSent += s.BytesSent;
            totalRecv += s.BytesReceived;

            string name = _names.Get(s.Key.Pid);
            string? host = Settings.ResolveHostNames ? _resolver.TryGet(s.Key.RemoteAddress) : null;
            if (!filter.Matches(s.Key, name, host)) continue;
            shown++;

            if (!_processIndex.TryGetValue(s.Key.Pid, out var proc))
            {
                proc = new ProcessNode(s.Key.Pid);
                _processIndex[s.Key.Pid] = proc;
                Processes.Add(proc);
            }
            proc.Generation = gen;
            proc.Name = name;

            var protocol = proc.GetOrAdd(s.Key.Protocol);
            protocol.Generation = gen;

            var endpoint = protocol.GetOrAdd(s.Key);
            endpoint.Generation = gen;
            endpoint.Update(s, name, host, _packets.Security.Get(ConversationKey.From(s.Key))?.Summary);
        }

        // Sweep nodes that no longer match, then recompute totals bottom-up.
        for (int i = Processes.Count - 1; i >= 0; i--)
        {
            var proc = Processes[i];
            if (proc.Generation != gen)
            {
                Processes.RemoveAt(i);
                _processIndex.Remove(proc.Pid);
                continue;
            }
            for (int j = proc.Protocols.Count - 1; j >= 0; j--)
            {
                var protocol = proc.Protocols[j];
                if (protocol.Generation != gen)
                {
                    proc.Protocols.RemoveAt(j);
                    proc.Index.Remove(protocol.Protocol);
                    continue;
                }
                for (int k = protocol.Endpoints.Count - 1; k >= 0; k--)
                {
                    var ep = protocol.Endpoints[k];
                    if (ep.Generation != gen)
                    {
                        protocol.Endpoints.RemoveAt(k);
                        protocol.Index.Remove(ep.Key);
                    }
                }
                protocol.Recalculate();
                if (SortByTraffic && protocol.Endpoints.Count <= 1000)
                    TreeNodeBase.SortByTotalDescending(protocol.Endpoints);
            }
            proc.Recalculate();
            if (SortByTraffic) TreeNodeBase.SortByTotalDescending(proc.Protocols);
        }
        if (SortByTraffic) TreeNodeBase.SortByTotalDescending(Processes);

        if (_selectedNode != null && _selectedNode.Generation != gen)
            SelectedNode = null;
        else
            SyncDetailRows();

        string filterKey = $"{FilterEndpoint}|{FilterProtocol}|{FilterProcess}";
        UpdateInspectorScope(reset: filterKey != _inspectorFilterKey);
        _inspectorFilterKey = filterKey;
        Inspector.Append();

        string filterNote = filter.IsEmpty ? "" : $"   (filter: {shown:N0} of {snapshot.Length:N0} shown)";
        TotalsText = $"{Processes.Count:N0} processes   {snapshot.Length:N0} connections   " +
                     $"↑ {ByteFormat.Format(totalSent)}   ↓ {ByteFormat.Format(totalRecv)}   " +
                     $"{_store.EventCount:N0} events   {_resolver.CachedCount:N0} hosts{filterNote}";

        if (_captureStart is DateTime start)
        {
            var end = _captureStop ?? DateTime.Now;
            DurationText = $"{start:HH:mm:ss} → {(_captureStop.HasValue ? end.ToString("HH:mm:ss") : "now")}  ({end - start:hh\\:mm\\:ss})";
        }
    }

    private void SyncDetailRows()
    {
        IEnumerable<EndpointNode> desired = _selectedNode switch
        {
            ProcessNode p => p.AllEndpoints(),
            ProtocolNode pr => pr.Endpoints,
            EndpointNode e => [e],
            _ => Processes.SelectMany(p => p.AllEndpoints())
        };
        var set = desired.ToHashSet();
        for (int i = DetailRows.Count - 1; i >= 0; i--)
            if (!set.Contains(DetailRows[i])) DetailRows.RemoveAt(i);
        if (DetailRows.Count != set.Count)
        {
            var existing = DetailRows.ToHashSet();
            foreach (var e in set)
                if (!existing.Contains(e)) DetailRows.Add(e);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Packet inspector scope: the packets of the selected process / protocol / endpoint
    // ---------------------------------------------------------------------------------------
    private string? _inspectorFilterKey;

    private void UpdateInspectorScope(bool reset)
    {
        IEnumerable<EndpointNode>? endpoints;
        string description;
        switch (_selectedNode)
        {
            case ProcessNode p:
                endpoints = p.AllEndpoints();
                description = $"{p.Name} (PID {p.Pid})";
                break;
            case ProtocolNode pr:
                endpoints = pr.Endpoints;
                description = $"{pr.Parent.Name} (PID {pr.Parent.Pid}) · {pr.Protocol}";
                break;
            case EndpointNode e:
                endpoints = [e];
                description = $"{e.ProcessName} (PID {e.Pid}) · {e.Protocol} {e.LocalEndpoint} → {e.RemoteEndpoint}";
                break;
            default:
                bool filtered = !TrafficFilter.Create(FilterEndpoint, FilterProtocol, FilterProcess).IsEmpty;
                endpoints = filtered ? Processes.SelectMany(p => p.AllEndpoints()) : null;
                description = filtered ? "all filtered connections" : "all captured packets (select a process or connection to narrow down)";
                break;
        }

        var keys = endpoints?.Select(e => ConversationKey.From(e.Key)).ToList();
        if (reset || keys == null)
            Inspector.SetScope(keys, description);
        else
            Inspector.ExtendScope(keys, description);
    }

    // ---------------------------------------------------------------------------------------
    // Filters
    // ---------------------------------------------------------------------------------------
    private void ClearFilters()
    {
        _filterEndpoint = ""; _filterProtocol = "All"; _filterProcess = "";
        OnPropertyChanged(nameof(FilterEndpoint));
        OnPropertyChanged(nameof(FilterProtocol));
        OnPropertyChanged(nameof(FilterProcess));
        Refresh();
    }

    private void FilterOnPid(TreeNodeBase node)
    {
        int pid = node switch
        {
            ProcessNode p => p.Pid,
            ProtocolNode pr => pr.Parent.Pid,
            EndpointNode e => e.Pid,
            _ => int.MinValue
        };
        if (pid != int.MinValue) FilterProcess = pid.ToString();
    }

    private string DescribeFilter()
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(FilterEndpoint)) parts.Add($"endpoint contains '{FilterEndpoint}'");
        if (FilterProtocol != "All") parts.Add($"protocol = {FilterProtocol}");
        if (!string.IsNullOrWhiteSpace(FilterProcess)) parts.Add($"process/PID = '{FilterProcess}'");
        return parts.Count == 0 ? "(none)" : string.Join("; ", parts);
    }

    private void SetExpanded(bool expanded)
    {
        foreach (var p in Processes)
        {
            p.IsExpanded = expanded;
            foreach (var pr in p.Protocols) pr.IsExpanded = expanded;
        }
    }

    // ---------------------------------------------------------------------------------------
    // Export
    // ---------------------------------------------------------------------------------------
    private static string DefaultFileName() =>
        $"IPTraffic_{Environment.MachineName}_{DateTime.Now:yyyyMMdd_HHmmss}.xlsx";

    private async Task ExportInteractiveAsync()
    {
        var path = AskExportPath?.Invoke(DefaultFileName());
        if (string.IsNullOrEmpty(path)) return;
        Settings.LastExportFolder = Path.GetDirectoryName(path) ?? "";
        await ExportAsync(path, applyFilter: true);
    }

    /// <summary>Exports the capture (optionally only rows matching the current filter) to Excel.</summary>
    public async Task<bool> ExportAsync(string path, bool applyFilter)
    {
        if (_isExporting) return false;
        _isExporting = true;
        CommandManager.InvalidateRequerySuggested();
        StatusText = $"Exporting to {path} ...";
        try
        {
            var filter = applyFilter ? TrafficFilter.Create(FilterEndpoint, FilterProtocol, FilterProcess) : TrafficFilter.Empty;
            var rows = _store.Snapshot()
                .Where(s => filter.Matches(s.Key, _names.Get(s.Key.Pid), _resolver.TryGet(s.Key.RemoteAddress)))
                .ToList();
            var info = new ExportInfo(_captureStart, _captureStop ?? (IsCapturing ? DateTime.Now : null),
                applyFilter ? DescribeFilter() : "(none)");

            await Task.Run(() =>
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
                ExcelExporter.Export(path, rows, _names, _resolver, info,
                    key => _packets.Security.Get(ConversationKey.From(key))?.Summary ?? "");
            });
            StatusText = $"Exported {rows.Count:N0} connections to {path}";
            return true;
        }
        catch (Exception ex)
        {
            StatusText = "Export failed: " + ex.Message;
            ShowError?.Invoke(StatusText);
            return false;
        }
        finally
        {
            _isExporting = false;
            CommandManager.InvalidateRequerySuggested();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Scheduling
    // ---------------------------------------------------------------------------------------
    private void EditSchedule()
    {
        var edited = AskSchedule?.Invoke(Settings.Schedule.Clone());
        if (edited == null) return;
        Settings.Schedule = edited;
        _scheduler.Settings = edited;
        Settings.Save();
        OnScheduleTick();
    }

    private void OnScheduleTick()
    {
        var now = DateTime.Now;

        if (_cliStopAt is DateTime stopAt && now >= stopAt && IsCapturing)
        {
            _ = StopCaptureAsync();
        }
        else
        {
            switch (_scheduler.Evaluate(now, IsCapturing))
            {
                case ScheduleAction.Start:
                    StartCapture(bySchedule: true);
                    break;
                case ScheduleAction.Stop when IsCapturing && _startedBySchedule:
                    _ = StopCaptureAsync(bySchedule: true);
                    break;
            }
        }

        ScheduleText = _cliStopAt is DateTime s
            ? $"Command line: stop {s:ddd HH:mm}"
            : _scheduler.Describe(now);
    }

    public void ApplyCommandLine(CommandLineOptions options)
    {
        _cliExportFolder = options.ExportFolder;
        _cliExitAfterExport = options.ExitAfterExport;
        if (!options.Start) return;
        if (StartCapture(false) && options.DurationMinutes is int minutes && minutes > 0)
            _cliStopAt = DateTime.Now.AddMinutes(minutes);
        OnScheduleTick();
    }

    // ---------------------------------------------------------------------------------------

    private static void OnUi(Action action) =>
        Application.Current?.Dispatcher.BeginInvoke(action);

    public void Dispose()
    {
        _refreshTimer.Stop();
        _scheduleTimer.Stop();
        _etw?.Dispose();
        _raw?.Dispose();
    }
}

/// <summary>View filter: endpoint text, protocol and process name or PID.</summary>
public sealed class TrafficFilter
{
    public static readonly TrafficFilter Empty = new("", "All", "");

    private readonly string _endpoint;
    private readonly string _protocol;
    private readonly string _process;
    private readonly int? _pid;

    private TrafficFilter(string endpoint, string protocol, string process)
    {
        _endpoint = endpoint.Trim();
        _protocol = string.IsNullOrWhiteSpace(protocol) ? "All" : protocol;
        _process = process.Trim();
        _pid = int.TryParse(_process, out var pid) ? pid : null;
    }

    public static TrafficFilter Create(string? endpoint, string? protocol, string? process) =>
        new(endpoint ?? "", protocol ?? "All", process ?? "");

    public bool IsEmpty => _endpoint.Length == 0 && _protocol == "All" && _process.Length == 0;

    public bool Matches(TrafficKey key, string processName, string? host)
    {
        switch (_protocol)
        {
            case "All": break;
            case "Other":
                if (key.Protocol is "TCP" or "UDP") return false;
                break;
            default:
                if (!string.Equals(key.Protocol, _protocol, StringComparison.OrdinalIgnoreCase)) return false;
                break;
        }

        if (_process.Length > 0)
        {
            if (_pid is int pid)
            {
                if (key.Pid != pid) return false;
            }
            else if (!processName.Contains(_process, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        if (_endpoint.Length > 0)
        {
            var local = TrafficKey.FormatEndpoint(key.LocalAddress, key.LocalPort);
            var remote = TrafficKey.FormatEndpoint(key.RemoteAddress, key.RemotePort);
            if (!local.Contains(_endpoint, StringComparison.OrdinalIgnoreCase) &&
                !remote.Contains(_endpoint, StringComparison.OrdinalIgnoreCase) &&
                !(host != null && (host.Contains(_endpoint, StringComparison.OrdinalIgnoreCase) ||
                                   $"{host}:{key.RemotePort}".Contains(_endpoint, StringComparison.OrdinalIgnoreCase))))
                return false;
        }
        return true;
    }
}
