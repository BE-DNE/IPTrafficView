using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace IPTrafficView.Services;

/// <summary>
/// Asynchronous, cached reverse-DNS resolution (e.g. 52.123.200.37 → some.host.name).
/// <see cref="TryGet"/> never blocks: it returns the cached name or null and queues a lookup.
/// </summary>
public sealed class HostNameResolver
{
    private readonly ConcurrentDictionary<IPAddress, string?> _cache = new();
    private readonly ConcurrentDictionary<IPAddress, byte> _pending = new();
    private readonly SemaphoreSlim _gate = new(8);

    public bool Enabled { get; set; } = true;
    public int CachedCount => _cache.Count;

    public string? TryGet(IPAddress address)
    {
        if (_cache.TryGetValue(address, out var host))
            return host;
        if (Enabled)
            Queue(address);
        return null;
    }

    private void Queue(IPAddress address)
    {
        if (IPAddress.IsLoopback(address))
        {
            _cache[address] = "localhost";
            return;
        }
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast) || IsMulticast(address))
        {
            _cache[address] = null;
            return;
        }
        if (!_pending.TryAdd(address, 0))
            return;

        _ = Task.Run(async () =>
        {
            await _gate.WaitAsync().ConfigureAwait(false);
            string? name = null;
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                var entry = await Dns.GetHostEntryAsync(address.ToString(), cts.Token).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(entry.HostName) && entry.HostName != address.ToString())
                    name = entry.HostName;
            }
            catch
            {
                // No PTR record / timeout: keep the IP address.
            }
            finally
            {
                _gate.Release();
                _cache[address] = name;
                _pending.TryRemove(address, out _);
            }
        });
    }

    private static bool IsMulticast(IPAddress a) => a.AddressFamily switch
    {
        AddressFamily.InterNetwork => (a.GetAddressBytes()[0] & 0xF0) == 0xE0,
        AddressFamily.InterNetworkV6 => a.IsIPv6Multicast,
        _ => false
    };
}
