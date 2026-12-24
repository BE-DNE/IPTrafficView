using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using IPTrafficView.Models;

namespace IPTrafficView.Services;

/// <summary>
/// Raw socket capture (SIO_RCVALL, "receive all") of IPv4 packets on every local interface. It has two jobs:
/// <list type="bullet">
/// <item>count non-TCP/UDP traffic (ICMP, IGMP, GRE, ESP, ...) under the pseudo PID
/// <see cref="TrafficKey.UnattributedPid"/>, because ETW does not report those protocols;</item>
/// <item>keep a copy of every packet (headers + contents) in the <see cref="PacketStore"/> for the packet inspector.
/// Packets carry no PID; they are linked to the ETW rows by their conversation (protocol + endpoints).</item>
/// </list>
/// </summary>
public sealed class RawSocketCapture : IDisposable
{
    private readonly TrafficStore _store;
    private readonly PacketStore? _packets;
    private readonly List<Socket> _sockets = [];
    private readonly HashSet<IPAddress> _localAddresses = [];
    private CancellationTokenSource? _cts;

    public RawSocketCapture(TrafficStore store, PacketStore? packets = null)
    {
        _store = store;
        _packets = packets;
    }

    public event Action<string>? Error;

    /// <summary>Count ICMP/GRE/ESP/... traffic in the traffic store.</summary>
    public volatile bool RecordOtherProtocols = true;

    /// <summary>Store packet contents in the packet store.</summary>
    public volatile bool StorePackets = true;

    /// <summary>Maximum bytes kept per packet (the rest is cut off).</summary>
    public int SnapLength { get; set; } = 65535;

    public int ActiveInterfaces => _sockets.Count;

    public void Start()
    {
        if (_cts != null) return;
        _cts = new CancellationTokenSource();
        var token = _cts.Token;

        var addresses = GetLocalIPv4Addresses().ToList();
        lock (_localAddresses)
        {
            _localAddresses.Clear();
            foreach (var a in addresses) _localAddresses.Add(a);
        }

        foreach (var address in addresses)
        {
            Socket? socket = null;
            try
            {
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                socket.Bind(new IPEndPoint(address, 0));
                socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
                socket.ReceiveBufferSize = 8 * 1024 * 1024; // absorb bursts so the kernel drops fewer packets
                socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), new byte[4]);
                _sockets.Add(socket);
                var s = socket;
                _ = Task.Run(() => ReceiveLoop(s, address, token), token);
            }
            catch (Exception ex)
            {
                socket?.Dispose();
                Error?.Invoke($"Raw capture unavailable on {address}: {ex.Message}");
            }
        }
    }

    private async Task ReceiveLoop(Socket socket, IPAddress local, CancellationToken token)
    {
        var buffer = new byte[65535];
        while (!token.IsCancellationRequested)
        {
            int n;
            try
            {
                n = await socket.ReceiveAsync(buffer, SocketFlags.None, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.MessageSize) { continue; }
            catch (Exception ex)
            {
                if (!token.IsCancellationRequested) Error?.Invoke($"Raw capture on {local} stopped: {ex.Message}");
                return;
            }
            try
            {
                Process(buffer, n, local);
            }
            catch
            {
                // A malformed packet must never stop the capture loop.
            }
        }
    }

    private void Process(byte[] buffer, int length, IPAddress local)
    {
        var packet = buffer.AsSpan(0, length);
        if (packet.Length < 20 || (packet[0] >> 4) != 4) return;

        byte protocol = packet[9];
        int ihl = (packet[0] & 0x0F) * 4;
        int totalLength = (packet[2] << 8) | packet[3];
        if (totalLength <= 0 || totalLength > packet.Length) totalLength = packet.Length;

        var src = new IPAddress(packet.Slice(12, 4));
        var dst = new IPAddress(packet.Slice(16, 4));
        bool outbound = IsLocal(src, local);
        var remote = outbound ? dst : src;
        var localAddr = outbound ? src : dst;
        bool tcpUdp = protocol is 6 or 17;

        if (!tcpUdp && RecordOtherProtocols)
        {
            var key = new TrafficKey(TrafficKey.UnattributedPid, ProtocolName(protocol), localAddr, 0, remote, 0);
            _store.Record(key, totalLength, outbound);
        }

        if (!StorePackets || _packets == null) return;

        int localPort = 0, remotePort = 0;
        bool firstFragment = ((packet[6] & 0x1F) | packet[7]) == 0;
        if (tcpUdp && firstFragment && packet.Length >= ihl + 4)
        {
            int sport = (packet[ihl] << 8) | packet[ihl + 1];
            int dport = (packet[ihl + 2] << 8) | packet[ihl + 3];
            localPort = outbound ? sport : dport;
            remotePort = outbound ? dport : sport;
        }
        string proto = protocol switch { 6 => "TCP", 17 => "UDP", _ => ProtocolName(protocol) };
        var conversation = new ConversationKey(proto, localAddr, localPort, remote, remotePort);

        int keep = Math.Min(length, SnapLength);
        _packets.Add(DateTime.Now, packet[..keep].ToArray(), totalLength, outbound, conversation);
    }

    /// <summary>
    /// A packet is outbound when its source is one of this machine's addresses. Loopback-style traffic
    /// between two local addresses counts as outbound on the interface that received it.
    /// </summary>
    private bool IsLocal(IPAddress source, IPAddress socketAddress)
    {
        if (source.Equals(socketAddress)) return true;
        lock (_localAddresses) return _localAddresses.Contains(source);
    }

    public static string ProtocolName(byte protocol) => protocol switch
    {
        1 => "ICMP",
        2 => "IGMP",
        4 => "IP-in-IP",
        41 => "IPv6-in-IPv4",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        103 => "PIM",
        112 => "VRRP",
        132 => "SCTP",
        _ => $"IP-{protocol}"
    };

    private static IEnumerable<IPAddress> GetLocalIPv4Addresses() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(u => u.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
            .Distinct();

    public void Stop()
    {
        _cts?.Cancel();
        foreach (var s in _sockets)
        {
            try { s.Dispose(); } catch { /* ignore */ }
        }
        _sockets.Clear();
        _cts?.Dispose();
        _cts = null;
    }

    public void Dispose() => Stop();
}
