using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using IPTrafficView.Models;

namespace IPTrafficView.Services;

/// <summary>
/// Optional capture of non-TCP/UDP IPv4 traffic (ICMP, IGMP, GRE, ESP, ...) using raw sockets
/// in promiscuous "receive all" mode (SIO_RCVALL). The kernel does not attribute these packets
/// to a process, so they are recorded under the pseudo PID <see cref="TrafficKey.UnattributedPid"/>.
/// TCP and UDP are ignored here because ETW already captures them per process.
/// </summary>
public sealed class RawSocketCapture : IDisposable
{
    private readonly TrafficStore _store;
    private readonly List<Socket> _sockets = [];
    private CancellationTokenSource? _cts;

    public RawSocketCapture(TrafficStore store) => _store = store;

    public event Action<string>? Error;

    public int ActiveInterfaces => _sockets.Count;

    public void Start()
    {
        if (_cts != null) return;
        _cts = new CancellationTokenSource();
        var token = _cts.Token;

        foreach (var address in GetLocalIPv4Addresses())
        {
            Socket? socket = null;
            try
            {
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                socket.Bind(new IPEndPoint(address, 0));
                socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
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
            Parse(buffer.AsSpan(0, n), local);
        }
    }

    private void Parse(ReadOnlySpan<byte> packet, IPAddress local)
    {
        if (packet.Length < 20 || (packet[0] >> 4) != 4) return;

        byte protocol = packet[9];
        if (protocol is 6 or 17) return; // TCP/UDP handled by ETW (with PID)

        int totalLength = (packet[2] << 8) | packet[3];
        if (totalLength <= 0 || totalLength > packet.Length) totalLength = packet.Length;

        var src = new IPAddress(packet.Slice(12, 4));
        var dst = new IPAddress(packet.Slice(16, 4));
        bool outbound = src.Equals(local);
        var remote = outbound ? dst : src;
        var localAddr = outbound ? src : dst;

        var key = new TrafficKey(TrafficKey.UnattributedPid, ProtocolName(protocol), localAddr, 0, remote, 0);
        _store.Record(key, totalLength, outbound);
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
