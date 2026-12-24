using System.IO;
using IPTrafficView.Models;

namespace IPTrafficView.Helpers;

/// <summary>
/// Writes packets to a classic libpcap file (LINKTYPE_RAW: every record starts at the IP header),
/// which opens in Wireshark, tcpdump, NetworkMiner, ...
/// </summary>
public static class PcapWriter
{
    private const uint Magic = 0xA1B2C3D4;
    private const uint LinkTypeRaw = 101;

    public static void Write(string path, IEnumerable<CapturedPacket> packets)
    {
        using var stream = File.Create(path);
        using var w = new BinaryWriter(stream);
        w.Write(Magic);
        w.Write((ushort)2);     // version major
        w.Write((ushort)4);     // version minor
        w.Write(0);             // thiszone
        w.Write(0u);            // sigfigs
        w.Write(65535u);        // snaplen
        w.Write(LinkTypeRaw);

        foreach (var p in packets)
        {
            var utc = p.Timestamp.ToUniversalTime();
            long unixTicks = utc.Ticks - DateTime.UnixEpoch.Ticks;
            w.Write((uint)(unixTicks / TimeSpan.TicksPerSecond));
            w.Write((uint)(unixTicks % TimeSpan.TicksPerSecond / 10));
            w.Write((uint)p.Data.Length);
            w.Write((uint)Math.Max(p.OriginalLength, p.Data.Length));
            w.Write(p.Data);
        }
    }
}
