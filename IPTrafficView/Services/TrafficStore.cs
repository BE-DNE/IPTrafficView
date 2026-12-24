using System.Collections.Concurrent;
using IPTrafficView.Models;

namespace IPTrafficView.Services;

/// <summary>
/// Aggregates captured traffic per <see cref="TrafficKey"/>. Thread-safe.
/// </summary>
public sealed class TrafficStore
{
    private readonly ConcurrentDictionary<TrafficKey, ConnectionStats> _map = new();
    private long _eventCount;

    public long EventCount => Interlocked.Read(ref _eventCount);
    public int ConnectionCount => _map.Count;

    public void Record(TrafficKey key, int bytes, bool outbound)
    {
        var stats = _map.GetOrAdd(key, static k => new ConnectionStats(k));
        stats.Add(bytes, outbound);
        Interlocked.Increment(ref _eventCount);
    }

    public ConnectionStats[] Snapshot() => _map.Values.ToArray();

    public void Clear()
    {
        _map.Clear();
        Interlocked.Exchange(ref _eventCount, 0);
    }
}
