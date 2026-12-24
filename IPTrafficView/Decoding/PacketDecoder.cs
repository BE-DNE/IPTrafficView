using System.Net;
using IPTrafficView.Models;
using static IPTrafficView.Decoding.Bytes;

namespace IPTrafficView.Decoding;

/// <summary>
/// Wireshark-style dissector for one raw IP packet: IPv4/IPv6 → TCP/UDP/ICMP/ESP/AH/GRE → application
/// protocols (TLS, DTLS, QUIC, IKE, WireGuard, OpenVPN, SSH, SMB, DNS, HTTP, ...).
/// Every decoder is defensive: a malformed or truncated packet yields a partial tree, never an exception.
/// </summary>
public static class PacketDecoder
{
    public static DecodedPacket Decode(CapturedPacket packet, SecurityAnalyzer? security = null) =>
        DecodeWithFindings(packet, security).Result;

    internal static DecodeContext DecodeWithFindings(CapturedPacket packet, SecurityAnalyzer? security)
    {
        var result = new DecodedPacket();
        var ctx = new DecodeContext(packet, result, security);
        try
        {
            var d = packet.Data;
            if (d.Length < 1)
            {
                result.Protocol = "?";
                return ctx;
            }
            int version = d[0] >> 4;
            if (version == 4) DecodeIPv4(ctx);
            else if (version == 6) DecodeIPv6(ctx);
            else
            {
                result.Protocol = "Unknown";
                result.Layers.Add(new PacketField("Unknown data", $"IP version {version}", 0, d.Length, FieldKind.Warning));
            }
        }
        catch (Exception ex)
        {
            result.Layers.Add(new PacketField("Decoder error", ex.Message, 0, 0, FieldKind.Warning));
        }

        if (packet.IsTruncated)
            result.Layers.Add(new PacketField("Packet truncated",
                $"captured {packet.Data.Length:N0} of {packet.OriginalLength:N0} bytes", 0, 0, FieldKind.Warning));

        AddSecuritySummary(ctx, security);
        return ctx;
    }

    // ---- Security summary ----------------------------------------------------------------------

    private static void AddSecuritySummary(DecodeContext ctx, SecurityAnalyzer? security)
    {
        var f = ctx.Findings;
        var state = security?.Get(ctx.Packet.Conversation);
        var r = ctx.Result;

        var layer = new PacketField("Security / encryption", "", r.PayloadOffset, r.PayloadLength, FieldKind.Layer);

        if (state != null && !state.IsEmpty)
        {
            layer.Secure("Conversation", state.Summary);
            if (!string.IsNullOrEmpty(state.Family)) layer.Secure("Protocol", state.Family + (state.Version is { Length: > 0 } v ? $" ({v})" : ""));
            if (!string.IsNullOrEmpty(state.Cipher)) layer.Secure(state.Negotiated ? "Negotiated cipher" : "Offered / assumed cipher", state.Cipher);
            if (!string.IsNullOrEmpty(state.ServerName)) layer.Secure("Server name (SNI)", state.ServerName);
            if (!string.IsNullOrEmpty(state.Alpn)) layer.Secure("Application protocol (ALPN)", state.Alpn);
            if (!string.IsNullOrEmpty(state.Detail)) layer.Secure("Details", state.Detail);
            if (state.HandshakePacket > 0) layer.Info("Learned from packet", $"#{state.HandshakePacket}");
            r.Encryption = state.Summary;
            if (r.Protocol.StartsWith("TLS") && state.Version is { } tv && tv.StartsWith("TLS 1."))
                r.Protocol = tv.Replace(" ", "v");
        }
        else if (!f.IsEmpty)
        {
            var text = SecurityAnalyzer.Describe(f);
            layer.Secure("This packet", text);
            r.Encryption = text;
        }
        else if (r.PayloadLength > 0)
        {
            layer.Info("No encryption handshake seen for this conversation",
                "start the capture before the connection is opened to see the negotiated cipher");
        }
        else
        {
            return;
        }
        r.Layers.Add(layer);
    }

    // ---- IPv4 ----------------------------------------------------------------------------------

    private static void DecodeIPv4(DecodeContext ctx)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        if (d.Length < 20)
        {
            r.Protocol = "IPv4";
            r.Layers.Add(new PacketField("IPv4 (truncated)", "", 0, d.Length, FieldKind.Warning));
            return;
        }

        int ihl = (d[0] & 0x0F) * 4;
        int dscp = d[1] >> 2, ecn = d[1] & 3;
        int totalLength = U16(d, 2);
        ushort id = U16(d, 4);
        int flags = d[6] >> 5;
        int fragOffset = U16(d, 6) & 0x1FFF;
        byte ttl = d[8], proto = d[9];
        ushort checksum = U16(d, 10);
        var src = new IPAddress(d.AsSpan(12, 4));
        var dst = new IPAddress(d.AsSpan(16, 4));
        r.Source = src.ToString();
        r.Destination = dst.ToString();

        var ip = new PacketField("Internet Protocol Version 4", $"{src} → {dst}", 0, Math.Min(ihl, d.Length), FieldKind.Layer);
        r.Layers.Add(ip);
        ip.Add("Version", "4", 0, 1);
        ip.Add("Header length", $"{ihl} bytes ({ihl / 4} × 32-bit words)", 0, 1);
        ip.Add("Differentiated services", $"0x{d[1]:X2}  DSCP {Names.Dscp(dscp)}, ECN {Names.Ecn(ecn)}", 1, 1);
        ip.Add("Total length", $"{totalLength}", 2, 2);
        ip.Add("Identification", $"0x{id:X4} ({id})", 4, 2);
        var fl = ip.Add("Flags", $"0x{flags:X}  {((flags & 2) != 0 ? "Don't fragment" : "")}{((flags & 1) != 0 ? " More fragments" : "")}".TrimEnd(), 6, 1);
        fl.Add("Reserved bit", (flags & 4) != 0 ? "Set" : "Not set", 6, 1);
        fl.Add("Don't fragment (DF)", (flags & 2) != 0 ? "Set" : "Not set", 6, 1);
        fl.Add("More fragments (MF)", (flags & 1) != 0 ? "Set" : "Not set", 6, 1);
        ip.Add("Fragment offset", $"{fragOffset * 8} bytes", 6, 2);
        ip.Add("Time to live", ttl.ToString(), 8, 1);
        ip.Add("Protocol", $"{Names.IpProtocol(proto)} ({proto})", 9, 1);
        ip.Add("Header checksum", checksum == 0 ? "0x0000 (offloaded to the NIC)" : $"0x{checksum:X4}", 10, 2);
        ip.Add("Source address", src.ToString(), 12, 4);
        ip.Add("Destination address", dst.ToString(), 16, 4);
        if (ihl > 20 && Has(d, 20, ihl - 20))
            ip.Add("Options", $"{ihl - 20} bytes  {Hex(d, 20, ihl - 20)}", 20, ihl - 20);

        var diag = new HeaderDiagram("IPv4 header (RFC 791)", 0)
            .Cell(0, 4, "Ver", "4")
            .Cell(4, 4, "IHL", (ihl / 4).ToString())
            .Cell(8, 6, "DSCP", dscp.ToString())
            .Cell(14, 2, "ECN", ecn.ToString())
            .Cell(16, 16, "Total Length", totalLength.ToString())
            .Cell(32, 16, "Identification", $"0x{id:X4}")
            .Cell(48, 3, "Flags", Bits((uint)flags, 3))
            .Cell(51, 13, "Fragment Offset", fragOffset.ToString())
            .Cell(64, 8, "Time to Live", ttl.ToString())
            .Cell(72, 8, "Protocol", $"{proto} {Names.IpProtocol(proto)}")
            .Cell(80, 16, "Header Checksum", $"0x{checksum:X4}")
            .Cell(96, 32, "Source Address", src.ToString())
            .Cell(128, 32, "Destination Address", dst.ToString());
        if (ihl > 20) diag.Cell(160, (ihl - 20) * 8, "Options", Hex(d, 20, ihl - 20, 12));
        r.Diagrams.Add(diag);

        int end = totalLength > 0 && totalLength <= d.Length ? totalLength : d.Length;
        r.Protocol = Names.IpProtocol(proto);
        if (fragOffset != 0)
        {
            r.Info = $"Fragment at offset {fragOffset * 8} (id 0x{id:X4})";
            ip.Info("Non-first fragment", "upper-layer header is in the first fragment");
            r.PayloadOffset = ihl;
            r.PayloadLength = Math.Max(0, end - ihl);
            return;
        }
        DecodeTransport(ctx, proto, ihl, end - ihl);
    }

    // ---- IPv6 ----------------------------------------------------------------------------------

    private static void DecodeIPv6(DecodeContext ctx)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        if (d.Length < 40)
        {
            r.Protocol = "IPv6";
            r.Layers.Add(new PacketField("IPv6 (truncated)", "", 0, d.Length, FieldKind.Warning));
            return;
        }
        int tc = (int)((U32(d, 0) >> 20) & 0xFF);
        uint flow = U32(d, 0) & 0xFFFFF;
        int payloadLength = U16(d, 4);
        byte next = d[6], hop = d[7];
        var src = new IPAddress(d.AsSpan(8, 16));
        var dst = new IPAddress(d.AsSpan(24, 16));
        r.Source = src.ToString();
        r.Destination = dst.ToString();

        var ip = new PacketField("Internet Protocol Version 6", $"{src} → {dst}", 0, 40, FieldKind.Layer);
        r.Layers.Add(ip);
        ip.Add("Version", "6", 0, 1);
        ip.Add("Traffic class", $"0x{tc:X2}  DSCP {Names.Dscp(tc >> 2)}, ECN {Names.Ecn(tc & 3)}", 0, 2);
        ip.Add("Flow label", $"0x{flow:X5}", 1, 3);
        ip.Add("Payload length", payloadLength.ToString(), 4, 2);
        ip.Add("Next header", $"{Names.IpProtocol(next)} ({next})", 6, 1);
        ip.Add("Hop limit", hop.ToString(), 7, 1);
        ip.Add("Source address", src.ToString(), 8, 16);
        ip.Add("Destination address", dst.ToString(), 24, 16);

        r.Diagrams.Add(new HeaderDiagram("IPv6 header (RFC 8200)", 0)
            .Cell(0, 4, "Ver", "6")
            .Cell(4, 8, "Traffic Class", $"0x{tc:X2}")
            .Cell(12, 20, "Flow Label", $"0x{flow:X5}")
            .Cell(32, 16, "Payload Length", payloadLength.ToString())
            .Cell(48, 8, "Next Header", $"{next} {Names.IpProtocol(next)}")
            .Cell(56, 8, "Hop Limit", hop.ToString())
            .Cell(64, 128, "Source Address", src.ToString())
            .Cell(192, 128, "Destination Address", dst.ToString()));

        int offset = 40;
        int end = Math.Min(d.Length, 40 + payloadLength);
        // Skip extension headers.
        while (next is 0 or 43 or 60 or 44 && Has(d, offset, 8))
        {
            int len = next == 44 ? 8 : (d[offset + 1] + 1) * 8;
            ip.Add($"Extension header: {Names.IpProtocol(next)}", $"{len} bytes", offset, len);
            next = d[offset];
            offset += len;
        }
        r.Protocol = Names.IpProtocol(next);
        DecodeTransport(ctx, next, offset, end - offset);
    }

    // ---- Transport -----------------------------------------------------------------------------

    private static void DecodeTransport(DecodeContext ctx, byte proto, int offset, int length)
    {
        length = Math.Max(0, Math.Min(length, ctx.Data.Length - offset));
        switch (proto)
        {
            case 6: DecodeTcp(ctx, offset, length); break;
            case 17: DecodeUdp(ctx, offset, length); break;
            case 1: DecodeIcmp(ctx, offset, length, false); break;
            case 58: DecodeIcmp(ctx, offset, length, true); break;
            case 50: VpnDecoders.DecodeEsp(ctx, offset, length, ctx.Result.Layers); break;
            case 51: DecodeAh(ctx, offset, length); break;
            case 47: VpnDecoders.DecodeGre(ctx, offset, length); break;
            default:
                ctx.Result.PayloadOffset = offset;
                ctx.Result.PayloadLength = length;
                ctx.Result.Info = $"{Names.IpProtocol(proto)} payload, {length} bytes";
                ctx.Result.Layers.Add(new PacketField(Names.IpProtocol(proto), $"{length} bytes", offset, length, FieldKind.Layer));
                break;
        }
    }

    private static void DecodeTcp(DecodeContext ctx, int o, int length)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        if (length < 20 || !Has(d, o, 20))
        {
            r.Layers.Add(new PacketField("TCP (truncated)", "", o, length, FieldKind.Warning));
            return;
        }
        int sport = U16(d, o), dport = U16(d, o + 2);
        uint seq = U32(d, o + 4), ack = U32(d, o + 8);
        int hlen = (d[o + 12] >> 4) * 4;
        int flags = ((d[o + 12] & 1) << 8) | d[o + 13];
        ushort win = U16(d, o + 14), csum = U16(d, o + 16), urg = U16(d, o + 18);
        ctx.SourcePort = sport;
        ctx.DestinationPort = dport;
        ctx.TcpSequence = seq;
        hlen = Math.Clamp(hlen, 20, length);
        int payload = length - hlen;

        string flagText = TcpFlags(flags);
        var tcp = new PacketField("Transmission Control Protocol",
            $"Src port {sport}, Dst port {dport}, Seq {seq}, Ack {ack}, Len {payload}", o, hlen, FieldKind.Layer);
        r.Layers.Add(tcp);
        tcp.Add("Source port", PortText(sport), o, 2);
        tcp.Add("Destination port", PortText(dport), o + 2, 2);
        tcp.Add("Sequence number", seq.ToString(), o + 4, 4);
        tcp.Add("Acknowledgment number", ack.ToString(), o + 8, 4);
        tcp.Add("Header length", $"{hlen} bytes ({hlen / 4})", o + 12, 1);
        var ff = tcp.Add("Flags", $"0x{flags:X3} [{flagText}]", o + 12, 2);
        string[] names = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"];
        for (int i = names.Length - 1; i >= 0; i--)
            ff.Add(names[i], (flags & (1 << i)) != 0 ? "Set" : "Not set", o + (i == 8 ? 12 : 13), 1);
        tcp.Add("Window", win.ToString(), o + 14, 2);
        tcp.Add("Checksum", csum == 0 ? "0x0000 (offloaded)" : $"0x{csum:X4}", o + 16, 2);
        tcp.Add("Urgent pointer", urg.ToString(), o + 18, 2);

        var diag = new HeaderDiagram("TCP header (RFC 9293)", o)
            .Cell(0, 16, "Source Port", sport.ToString())
            .Cell(16, 16, "Destination Port", dport.ToString())
            .Cell(32, 32, "Sequence Number", seq.ToString())
            .Cell(64, 32, "Acknowledgment Number", ack.ToString())
            .Cell(96, 4, "Offset", (hlen / 4).ToString())
            .Cell(100, 3, "Rsvd", "0")
            .Cell(103, 1, "AE", Bit(flags, 8))
            .Cell(104, 1, "C", Bit(flags, 7))
            .Cell(105, 1, "E", Bit(flags, 6))
            .Cell(106, 1, "U", Bit(flags, 5))
            .Cell(107, 1, "A", Bit(flags, 4))
            .Cell(108, 1, "P", Bit(flags, 3))
            .Cell(109, 1, "R", Bit(flags, 2))
            .Cell(110, 1, "S", Bit(flags, 1))
            .Cell(111, 1, "F", Bit(flags, 0))
            .Cell(112, 16, "Window", win.ToString())
            .Cell(128, 16, "Checksum", $"0x{csum:X4}")
            .Cell(144, 16, "Urgent Pointer", urg.ToString());

        if (hlen > 20)
        {
            var opts = tcp.Add("Options", $"{hlen - 20} bytes", o + 20, hlen - 20);
            string summary = DecodeTcpOptions(d, o + 20, hlen - 20, opts);
            opts.Value = summary;
            diag.Cell(160, (hlen - 20) * 8, "Options", summary);
        }
        r.Diagrams.Add(diag);

        r.Protocol = "TCP";
        r.Info = $"{sport} → {dport} [{flagText}] Seq={seq}{((flags & 0x10) != 0 ? $" Ack={ack}" : "")} Win={win} Len={payload}";
        r.PayloadOffset = o + hlen;
        r.PayloadLength = payload;

        if (payload > 0)
            AppDecoders.DecodeTcpPayload(ctx, o + hlen, payload);
    }

    private static string Bit(int value, int bit) => ((value >> bit) & 1).ToString();

    private static string TcpFlags(int flags)
    {
        var parts = new List<string>(4);
        if ((flags & 0x02) != 0) parts.Add("SYN");
        if ((flags & 0x01) != 0) parts.Add("FIN");
        if ((flags & 0x04) != 0) parts.Add("RST");
        if ((flags & 0x08) != 0) parts.Add("PSH");
        if ((flags & 0x10) != 0) parts.Add("ACK");
        if ((flags & 0x20) != 0) parts.Add("URG");
        if ((flags & 0x40) != 0) parts.Add("ECE");
        if ((flags & 0x80) != 0) parts.Add("CWR");
        if ((flags & 0x100) != 0) parts.Add("AE");
        return parts.Count == 0 ? "<none>" : string.Join(", ", parts);
    }

    private static string DecodeTcpOptions(byte[] d, int o, int length, PacketField parent)
    {
        var summary = new List<string>();
        int end = Math.Min(o + length, d.Length);
        while (o < end)
        {
            byte kind = d[o];
            if (kind == 0) { parent.Add("End of option list", "", o, 1); break; }
            if (kind == 1) { parent.Add("No-operation (NOP)", "", o, 1); o++; continue; }
            if (o + 1 >= end) break;
            int len = d[o + 1];
            if (len < 2 || o + len > end) { parent.Add("Malformed option", $"kind {kind}", o, end - o, FieldKind.Warning); break; }
            switch (kind)
            {
                case 2:
                    parent.Add("Maximum segment size", $"{U16(d, o + 2)} bytes", o, len);
                    summary.Add($"MSS={U16(d, o + 2)}");
                    break;
                case 3:
                    parent.Add("Window scale", $"{d[o + 2]} (multiply by {1 << Math.Min((int)d[o + 2], 14)})", o, len);
                    summary.Add($"WS={1 << Math.Min((int)d[o + 2], 14)}");
                    break;
                case 4:
                    parent.Add("SACK permitted", "", o, len);
                    summary.Add("SACK_PERM");
                    break;
                case 5:
                    var sack = parent.Add("SACK", $"{(len - 2) / 8} block(s)", o, len);
                    for (int i = o + 2; i + 8 <= o + len; i += 8)
                        sack.Add("Block", $"{U32(d, i)} – {U32(d, i + 4)}", i, 8);
                    summary.Add("SACK");
                    break;
                case 8:
                    parent.Add("Timestamps", $"TSval {U32(d, o + 2)}, TSecr {U32(d, o + 6)}", o, len);
                    summary.Add($"TSval={U32(d, o + 2)}");
                    break;
                case 29:
                    parent.Add("TCP Authentication Option (TCP-AO)", $"KeyID {d[o + 2]}", o, len);
                    summary.Add("TCP-AO");
                    break;
                case 30:
                    parent.Add("Multipath TCP", $"subtype {d[o + 2] >> 4}", o, len);
                    summary.Add("MPTCP");
                    break;
                case 34:
                    parent.Add("TCP Fast Open cookie", Hex(d, o + 2, len - 2), o, len);
                    summary.Add("TFO");
                    break;
                default:
                    parent.Add($"Option kind {kind}", Hex(d, o + 2, len - 2), o, len);
                    summary.Add($"opt{kind}");
                    break;
            }
            o += len;
        }
        return string.Join(" ", summary);
    }

    private static void DecodeUdp(DecodeContext ctx, int o, int length)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        if (length < 8 || !Has(d, o, 8))
        {
            r.Layers.Add(new PacketField("UDP (truncated)", "", o, length, FieldKind.Warning));
            return;
        }
        int sport = U16(d, o), dport = U16(d, o + 2), ulen = U16(d, o + 4);
        ushort csum = U16(d, o + 6);
        ctx.SourcePort = sport;
        ctx.DestinationPort = dport;
        int payload = Math.Max(0, Math.Min(ulen > 0 ? ulen : length, length) - 8);

        var udp = new PacketField("User Datagram Protocol", $"Src port {sport}, Dst port {dport}, Len {payload}", o, 8, FieldKind.Layer);
        r.Layers.Add(udp);
        udp.Add("Source port", PortText(sport), o, 2);
        udp.Add("Destination port", PortText(dport), o + 2, 2);
        udp.Add("Length", ulen.ToString(), o + 4, 2);
        udp.Add("Checksum", csum == 0 ? "0x0000 (none / offloaded)" : $"0x{csum:X4}", o + 6, 2);

        r.Diagrams.Add(new HeaderDiagram("UDP header (RFC 768)", o)
            .Cell(0, 16, "Source Port", sport.ToString())
            .Cell(16, 16, "Destination Port", dport.ToString())
            .Cell(32, 16, "Length", ulen.ToString())
            .Cell(48, 16, "Checksum", $"0x{csum:X4}"));

        r.Protocol = "UDP";
        r.Info = $"{sport} → {dport} Len={payload}";
        r.PayloadOffset = o + 8;
        r.PayloadLength = payload;
        if (payload > 0)
            AppDecoders.DecodeUdpPayload(ctx, o + 8, payload);
    }

    private static void DecodeIcmp(DecodeContext ctx, int o, int length, bool v6)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        string name = v6 ? "ICMPv6" : "ICMP";
        if (length < 4 || !Has(d, o, 4))
        {
            r.Layers.Add(new PacketField($"{name} (truncated)", "", o, length, FieldKind.Warning));
            return;
        }
        byte type = d[o], code = d[o + 1];
        ushort csum = U16(d, o + 2);
        string typeName = v6 ? Icmp6Type(type) : Names.IcmpType(type, code);
        var icmp = new PacketField(v6 ? "Internet Control Message Protocol v6" : "Internet Control Message Protocol",
            typeName, o, Math.Min(8, length), FieldKind.Layer);
        r.Layers.Add(icmp);
        icmp.Add("Type", $"{type} ({typeName})", o, 1);
        icmp.Add("Code", code.ToString(), o + 1, 1);
        icmp.Add("Checksum", $"0x{csum:X4}", o + 2, 2);
        var diag = new HeaderDiagram($"{name} header (RFC {(v6 ? "4443" : "792")})", o)
            .Cell(0, 8, "Type", type.ToString())
            .Cell(8, 8, "Code", code.ToString())
            .Cell(16, 16, "Checksum", $"0x{csum:X4}");

        bool echo = v6 ? type is 128 or 129 : type is 0 or 8;
        if (echo && Has(d, o + 4, 4))
        {
            icmp.Add("Identifier", $"0x{U16(d, o + 4):X4}", o + 4, 2);
            icmp.Add("Sequence number", U16(d, o + 6).ToString(), o + 6, 2);
            diag.Cell(32, 16, "Identifier", $"0x{U16(d, o + 4):X4}").Cell(48, 16, "Sequence Number", U16(d, o + 6).ToString());
            r.Info = $"{typeName} id=0x{U16(d, o + 4):X4}, seq={U16(d, o + 6)}, ttl/hop={(d[0] >> 4 == 4 ? d[8] : d[7])}";
        }
        else
        {
            if (Has(d, o + 4, 4)) diag.Cell(32, 32, "Rest of Header", Hex(d, o + 4, 4));
            r.Info = typeName;
        }
        r.Diagrams.Add(diag);
        r.Protocol = name;
        r.PayloadOffset = o + 8;
        r.PayloadLength = Math.Max(0, length - 8);
        if (r.PayloadLength > 0)
        {
            var data = icmp.Add("Data", $"{r.PayloadLength} bytes", o + 8, r.PayloadLength);
            if (!v6 && type is 3 or 11 && r.PayloadLength >= 20)
                data.Info("Contains the IP header of the packet that caused this error");
        }
    }

    private static string Icmp6Type(byte t) => t switch
    {
        1 => "Destination unreachable",
        2 => "Packet too big",
        3 => "Time exceeded",
        4 => "Parameter problem",
        128 => "Echo request",
        129 => "Echo reply",
        133 => "Router solicitation",
        134 => "Router advertisement",
        135 => "Neighbor solicitation",
        136 => "Neighbor advertisement",
        143 => "Multicast listener report v2",
        _ => $"Type {t}"
    };

    private static void DecodeAh(DecodeContext ctx, int o, int length)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        if (length < 12 || !Has(d, o, 12))
        {
            r.Layers.Add(new PacketField("AH (truncated)", "", o, length, FieldKind.Warning));
            return;
        }
        byte next = d[o];
        int ahLen = (d[o + 1] + 2) * 4;
        uint spi = U32(d, o + 4), seq = U32(d, o + 8);
        var ah = new PacketField("IPsec Authentication Header", $"SPI 0x{spi:X8}, Seq {seq}", o, Math.Min(ahLen, length), FieldKind.Layer);
        r.Layers.Add(ah);
        ah.Add("Next header", $"{Names.IpProtocol(next)} ({next})", o, 1);
        ah.Add("Length", $"{ahLen} bytes", o + 1, 1);
        ah.Add("Security Parameters Index (SPI)", $"0x{spi:X8}", o + 4, 4);
        ah.Add("Sequence number", seq.ToString(), o + 8, 4);
        if (ahLen > 12) ah.Add("Integrity check value (ICV)", Hex(d, o + 12, ahLen - 12), o + 12, ahLen - 12);
        ah.Secure("Encryption", "None – AH only authenticates (integrity), the payload is readable");
        r.Diagrams.Add(new HeaderDiagram("AH header (RFC 4302)", o)
            .Cell(0, 8, "Next Header", next.ToString())
            .Cell(8, 8, "Payload Len", d[o + 1].ToString())
            .Cell(16, 16, "Reserved", "0")
            .Cell(32, 32, "Security Parameters Index", $"0x{spi:X8}")
            .Cell(64, 32, "Sequence Number", seq.ToString())
            .Cell(96, Math.Max(32, (ahLen - 12) * 8), "Integrity Check Value", Hex(d, o + 12, ahLen - 12, 12)));
        ctx.Findings.Family = "IPsec AH";
        ctx.Findings.Cipher = "none (authentication only)";
        r.Protocol = "AH";
        r.Info = $"AH (SPI=0x{spi:X8}, seq={seq})";
        DecodeTransport(ctx, next, o + ahLen, length - ahLen);
        r.Protocol = "AH/" + r.Protocol;
    }

    internal static string PortText(int port) =>
        Names.Service(port) is string s ? $"{port} ({s})" : port.ToString();
}
