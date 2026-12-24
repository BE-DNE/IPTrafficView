using System.Collections.ObjectModel;
using IPTrafficView.Helpers;
using IPTrafficView.Models;

namespace IPTrafficView.ViewModels;

/// <summary>Common totals for the three tree levels: process → protocol → endpoint.</summary>
public abstract class TreeNodeBase : ObservableObject
{
    private long _bytesSent, _bytesReceived, _packetsSent, _packetsReceived;
    private bool _isExpanded, _isSelected;

    internal int Generation;

    public long BytesSent => _bytesSent;
    public long BytesReceived => _bytesReceived;
    public long PacketsSent => _packetsSent;
    public long PacketsReceived => _packetsReceived;
    public long TotalBytes => _bytesSent + _bytesReceived;
    public long TotalPackets => _packetsSent + _packetsReceived;

    public string BytesSentText => ByteFormat.Format(_bytesSent);
    public string BytesReceivedText => ByteFormat.Format(_bytesReceived);
    public string TotalBytesText => ByteFormat.Format(TotalBytes);

    public string Summary =>
        $"{ByteFormat.Format(TotalBytes)}   ↑ {ByteFormat.Format(_bytesSent)}   ↓ {ByteFormat.Format(_bytesReceived)}   {TotalPackets:N0} pkts";

    public bool IsExpanded { get => _isExpanded; set => Set(ref _isExpanded, value); }
    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }

    /// <summary>Updates the counters; returns true (and notifies) when anything changed.</summary>
    protected bool SetTotals(long sent, long received, long packetsSent, long packetsReceived)
    {
        if (sent == _bytesSent && received == _bytesReceived && packetsSent == _packetsSent && packetsReceived == _packetsReceived)
            return false;
        _bytesSent = sent;
        _bytesReceived = received;
        _packetsSent = packetsSent;
        _packetsReceived = packetsReceived;
        OnPropertyChanged(nameof(BytesSent));
        OnPropertyChanged(nameof(BytesReceived));
        OnPropertyChanged(nameof(PacketsSent));
        OnPropertyChanged(nameof(PacketsReceived));
        OnPropertyChanged(nameof(TotalBytes));
        OnPropertyChanged(nameof(TotalPackets));
        OnPropertyChanged(nameof(BytesSentText));
        OnPropertyChanged(nameof(BytesReceivedText));
        OnPropertyChanged(nameof(TotalBytesText));
        OnPropertyChanged(nameof(Summary));
        return true;
    }

    internal static void SortByTotalDescending<T>(ObservableCollection<T> items) where T : TreeNodeBase
    {
        if (items.Count < 2) return;
        var desired = items.OrderByDescending(i => i.TotalBytes).ToList();
        for (int i = 0; i < desired.Count; i++)
        {
            int current = items.IndexOf(desired[i]);
            if (current != i) items.Move(current, i);
        }
    }
}

public sealed class ProcessNode(int pid) : TreeNodeBase
{
    private string _name = "";
    private int _connectionCount;

    internal readonly Dictionary<string, ProtocolNode> Index = new(StringComparer.OrdinalIgnoreCase);

    public int Pid { get; } = pid;
    public string Name { get => _name; set => Set(ref _name, value); }
    public int ConnectionCount { get => _connectionCount; private set => Set(ref _connectionCount, value); }
    public ObservableCollection<ProtocolNode> Protocols { get; } = [];

    internal ProtocolNode GetOrAdd(string protocol)
    {
        if (!Index.TryGetValue(protocol, out var node))
        {
            node = new ProtocolNode(this, protocol);
            Index[protocol] = node;
            Protocols.Add(node);
        }
        return node;
    }

    internal void Recalculate()
    {
        SetTotals(Protocols.Sum(p => p.BytesSent), Protocols.Sum(p => p.BytesReceived),
                  Protocols.Sum(p => p.PacketsSent), Protocols.Sum(p => p.PacketsReceived));
        ConnectionCount = Protocols.Sum(p => p.ConnectionCount);
    }

    public IEnumerable<EndpointNode> AllEndpoints() => Protocols.SelectMany(p => p.Endpoints);
}

public sealed class ProtocolNode(ProcessNode parent, string protocol) : TreeNodeBase
{
    private int _connectionCount;

    internal readonly Dictionary<TrafficKey, EndpointNode> Index = [];

    public ProcessNode Parent { get; } = parent;
    public string Protocol { get; } = protocol;
    public int ConnectionCount { get => _connectionCount; private set => Set(ref _connectionCount, value); }
    public ObservableCollection<EndpointNode> Endpoints { get; } = [];

    internal EndpointNode GetOrAdd(TrafficKey key)
    {
        if (!Index.TryGetValue(key, out var node))
        {
            node = new EndpointNode(this, key);
            Index[key] = node;
            Endpoints.Add(node);
        }
        return node;
    }

    internal void Recalculate()
    {
        SetTotals(Endpoints.Sum(e => e.BytesSent), Endpoints.Sum(e => e.BytesReceived),
                  Endpoints.Sum(e => e.PacketsSent), Endpoints.Sum(e => e.PacketsReceived));
        ConnectionCount = Endpoints.Count;
    }
}

/// <summary>Leaf node: one local endpoint ↔ remote endpoint pair. Also used as a row in the details grid.</summary>
public sealed class EndpointNode : TreeNodeBase
{
    private string _processName = "";
    private string? _remoteHost;
    private string _encryption = "";
    private DateTime _firstSeen, _lastSeen;

    public EndpointNode(ProtocolNode parent, TrafficKey key)
    {
        Parent = parent;
        Key = key;
        LocalAddress = key.LocalAddress.ToString();
        RemoteAddress = key.RemoteAddress.ToString();
        LocalEndpoint = TrafficKey.FormatEndpoint(key.LocalAddress, key.LocalPort);
    }

    public ProtocolNode Parent { get; }
    public TrafficKey Key { get; }

    public int Pid => Key.Pid;
    public string Protocol => Key.Protocol;
    public string LocalAddress { get; }
    public int LocalPort => Key.LocalPort;
    public string RemoteAddress { get; }
    public int RemotePort => Key.RemotePort;
    public string LocalEndpoint { get; }

    public string ProcessName { get => _processName; private set => Set(ref _processName, value); }
    public string RemoteHost => _remoteHost ?? "";

    /// <summary>"hostname:443" when the reverse lookup succeeded, otherwise "52.123.200.37:443".</summary>
    public string RemoteEndpoint => TrafficKey.FormatEndpoint(Key.RemoteAddress, Key.RemotePort, _remoteHost);

    /// <summary>"52.123.200.37:443" — always the numeric form.</summary>
    public string RemoteEndpointNumeric => TrafficKey.FormatEndpoint(Key.RemoteAddress, Key.RemotePort);

    public DateTime FirstSeen { get => _firstSeen; private set => Set(ref _firstSeen, value); }
    public DateTime LastSeen { get => _lastSeen; private set => Set(ref _lastSeen, value); }

    /// <summary>Encryption seen in the packet capture, e.g. "TLS 1.3 · TLS_AES_256_GCM_SHA384 (AES-256-GCM) · SNI x".</summary>
    public string Encryption { get => _encryption; private set => Set(ref _encryption, value); }

    public bool HasEncryption => _encryption.Length > 0;

    internal void Update(ConnectionStats stats, string processName, string? remoteHost, string? encryption = null)
    {
        ProcessName = processName;
        if (encryption != null && encryption != _encryption)
        {
            Encryption = encryption;
            OnPropertyChanged(nameof(HasEncryption));
        }
        if (_remoteHost != remoteHost)
        {
            _remoteHost = remoteHost;
            OnPropertyChanged(nameof(RemoteHost));
            OnPropertyChanged(nameof(RemoteEndpoint));
        }
        FirstSeen = stats.FirstSeen;
        LastSeen = stats.LastSeen;
        SetTotals(stats.BytesSent, stats.BytesReceived, stats.PacketsSent, stats.PacketsReceived);
    }
}
