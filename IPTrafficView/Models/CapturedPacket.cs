using System.Net;

namespace IPTrafficView.Models;

/// <summary>
/// Identifies a conversation independent of the owning process: protocol plus local and remote endpoint.
/// Used to link raw packets (which carry no PID) to the per-process <see cref="TrafficKey"/> rows from ETW.
/// </summary>
public readonly record struct ConversationKey(
    string Protocol,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort)
{
    public static ConversationKey From(TrafficKey key) =>
        new(key.Protocol, key.LocalAddress, key.LocalPort, key.RemoteAddress, key.RemotePort);

    public override string ToString() =>
        $"{Protocol} {TrafficKey.FormatEndpoint(LocalAddress, LocalPort)} ↔ {TrafficKey.FormatEndpoint(RemoteAddress, RemotePort)}";
}

/// <summary>One raw IP packet as received from the capture socket (IP header included).</summary>
public sealed class CapturedPacket
{
    public CapturedPacket(long number, DateTime timestamp, byte[] data, int originalLength, bool outbound, ConversationKey conversation)
    {
        Number = number;
        Timestamp = timestamp;
        Data = data;
        OriginalLength = originalLength;
        Outbound = outbound;
        Conversation = conversation;
    }

    /// <summary>Running packet number since the capture was (re)started, 1-based.</summary>
    public long Number { get; }
    public DateTime Timestamp { get; }

    /// <summary>The captured bytes, starting at the IP header (may be truncated to the snap length).</summary>
    public byte[] Data { get; }

    /// <summary>Length on the wire according to the IP header.</summary>
    public int OriginalLength { get; }
    public bool Outbound { get; }
    public ConversationKey Conversation { get; }
    public bool IsTruncated => Data.Length < OriginalLength;
}
