namespace IPTrafficView.Models;

/// <summary>
/// Thread-safe traffic counters for a single <see cref="TrafficKey"/>.
/// Updated from capture threads, read from the UI thread.
/// </summary>
public sealed class ConnectionStats
{
    private long _bytesSent;
    private long _bytesReceived;
    private long _packetsSent;
    private long _packetsReceived;
    private long _firstSeenTicks;
    private long _lastSeenTicks;

    public ConnectionStats(TrafficKey key)
    {
        Key = key;
        _firstSeenTicks = DateTime.Now.Ticks;
        _lastSeenTicks = _firstSeenTicks;
    }

    public TrafficKey Key { get; }

    public long BytesSent => Interlocked.Read(ref _bytesSent);
    public long BytesReceived => Interlocked.Read(ref _bytesReceived);
    public long PacketsSent => Interlocked.Read(ref _packetsSent);
    public long PacketsReceived => Interlocked.Read(ref _packetsReceived);
    public long TotalBytes => BytesSent + BytesReceived;
    public long TotalPackets => PacketsSent + PacketsReceived;
    public DateTime FirstSeen => new(Interlocked.Read(ref _firstSeenTicks));
    public DateTime LastSeen => new(Interlocked.Read(ref _lastSeenTicks));

    public void Add(int bytes, bool outbound)
    {
        if (bytes < 0) bytes = 0;
        if (outbound)
        {
            Interlocked.Add(ref _bytesSent, bytes);
            Interlocked.Increment(ref _packetsSent);
        }
        else
        {
            Interlocked.Add(ref _bytesReceived, bytes);
            Interlocked.Increment(ref _packetsReceived);
        }
        Interlocked.Exchange(ref _lastSeenTicks, DateTime.Now.Ticks);
    }
}
