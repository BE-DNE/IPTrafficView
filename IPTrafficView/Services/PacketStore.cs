using IPTrafficView.Decoding;
using IPTrafficView.Models;

namespace IPTrafficView.Services;

/// <summary>
/// Bounded in-memory ring buffer of captured packets (oldest are dropped first), plus the
/// per-conversation encryption information found in handshakes. Thread-safe.
/// </summary>
public sealed class PacketStore
{
    private readonly object _gate = new();
    private readonly LinkedList<CapturedPacket> _packets = new();
    private long _bytes;
    private long _nextNumber = 1;
    private long _dropped;

    public PacketStore(int maxPackets = 50_000, long maxBytes = 256L * 1024 * 1024)
    {
        MaxPackets = maxPackets;
        MaxBytes = maxBytes;
    }

    public int MaxPackets { get; set; }
    public long MaxBytes { get; set; }

    /// <summary>Tracks negotiated encryption (TLS, IKE, SSH, WireGuard, ...) per conversation.</summary>
    public SecurityAnalyzer Security { get; } = new();

    public int Count { get { lock (_gate) return _packets.Count; } }
    public long Bytes { get { lock (_gate) return _bytes; } }

    /// <summary>Packets removed from the buffer because it was full.</summary>
    public long Dropped => Interlocked.Read(ref _dropped);

    /// <summary>Number that the next added packet will get (so "all packets with Number &gt;= x" is a cheap live query).</summary>
    public long NextNumber { get { lock (_gate) return _nextNumber; } }

    public CapturedPacket Add(DateTime timestamp, byte[] data, int originalLength, bool outbound, ConversationKey conversation)
    {
        CapturedPacket packet;
        lock (_gate)
        {
            packet = new CapturedPacket(_nextNumber++, timestamp, data, originalLength, outbound, conversation);
            _packets.AddLast(packet);
            _bytes += data.Length;
            while (_packets.Count > 0 && (_packets.Count > MaxPackets || _bytes > MaxBytes))
            {
                _bytes -= _packets.First!.Value.Data.Length;
                _packets.RemoveFirst();
                _dropped++;
            }
        }

        try { Security.Inspect(packet); }
        catch { /* analysis is best effort, never break the capture */ }
        return packet;
    }

    /// <summary>Returns the buffered packets (in capture order) that match, starting at packet number <paramref name="fromNumber"/>.</summary>
    public List<CapturedPacket> Query(Func<ConversationKey, bool> match, long fromNumber = 0, int max = int.MaxValue)
    {
        var result = new List<CapturedPacket>();
        lock (_gate)
        {
            // Walk backwards to the first packet >= fromNumber, then forward: cheap for live "what's new" queries.
            var node = _packets.Last;
            while (node != null && node.Value.Number >= fromNumber) node = node.Previous;
            node = node == null ? _packets.First : node.Next;
            for (; node != null && result.Count < max; node = node.Next)
            {
                if (match(node.Value.Conversation)) result.Add(node.Value);
            }
        }
        return result;
    }

    public void Clear()
    {
        lock (_gate)
        {
            _packets.Clear();
            _bytes = 0;
            _nextNumber = 1;
        }
        Interlocked.Exchange(ref _dropped, 0);
        Security.Clear();
    }
}
