using System.Net;

namespace IPTrafficView.Models;

/// <summary>
/// Identifies one "conversation": a process talking over a protocol from a local endpoint to a remote endpoint.
/// </summary>
public readonly record struct TrafficKey(
    int Pid,
    string Protocol,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort)
{
    /// <summary>Pseudo PID used for raw-socket traffic that cannot be attributed to a process.</summary>
    public const int UnattributedPid = -1;

    public static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    public static string FormatEndpoint(IPAddress address, int port, string? hostName = null)
    {
        string host = !string.IsNullOrEmpty(hostName)
            ? hostName
            : address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? (port > 0 ? $"[{address}]" : address.ToString())
                : address.ToString();
        return port > 0 ? $"{host}:{port}" : host;
    }
}
