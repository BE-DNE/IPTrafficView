using IPTrafficView.Models;
using static IPTrafficView.Decoding.Bytes;

namespace IPTrafficView.Decoding;

/// <summary>VPN / tunnel protocols: IPsec (ESP, IKEv1/v2), WireGuard, OpenVPN, L2TP, GRE/PPTP.</summary>
internal static class VpnDecoders
{
    // ---- IPsec ESP -------------------------------------------------------------------------------

    public static void DecodeEsp(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        if (len < 8 || !Has(d, o, 8))
        {
            layers.Add(new PacketField("ESP (truncated)", "", o, len, FieldKind.Warning));
            return;
        }
        uint spi = U32(d, o), seq = U32(d, o + 4);
        var esp = new PacketField("Encapsulating Security Payload (IPsec ESP)", $"SPI 0x{spi:X8}, Seq {seq}", o, len, FieldKind.Layer);
        layers.Add(esp);
        esp.Add("Security Parameters Index (SPI)", $"0x{spi:X8}", o, 4);
        esp.Add("Sequence number", seq.ToString(), o + 4, 4);
        esp.Add("Encrypted payload (IV + data + padding + ICV)", $"{len - 8} bytes", o + 8, len - 8, FieldKind.Security);

        var ike = ctx.Security?.GetVpnPeer(ctx.Packet.Conversation.RemoteAddress);
        string cipher = ike?.Cipher is { Length: > 0 } c
            ? $"IKE SA uses {c}; the ESP (child SA) cipher is negotiated inside the encrypted IKE_AUTH exchange and is usually the same"
            : "negotiated by IKE (UDP 500/4500); start the capture before the tunnel comes up to see it";
        esp.Secure("Encryption", cipher);

        r.Diagrams.Add(new HeaderDiagram("ESP packet (RFC 4303)", o)
            .Cell(0, 32, "Security Parameters Index (SPI)", $"0x{spi:X8}")
            .Cell(32, 32, "Sequence Number", seq.ToString())
            .Cell(64, 64, "Payload Data* (variable, encrypted)", $"{len - 8} bytes")
            .Cell(128, 32, "… Padding · Pad Length · Next Header · ICV", "encrypted / authenticated"));

        ctx.Findings.Family = "IPsec ESP";
        ctx.Findings.Cipher ??= ike?.Cipher;
        ctx.Findings.Negotiated = ike?.Negotiated ?? false;
        r.Protocol = "ESP";
        r.Info = $"ESP (SPI=0x{spi:X8}) seq={seq}";
        r.PayloadOffset = o + 8;
        r.PayloadLength = Math.Max(0, len - 8);
    }

    // ---- IKE (ISAKMP) ----------------------------------------------------------------------------

    public static void DecodeIke(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        if (len < 28 || !Has(d, o, 28))
        {
            layers.Add(new PacketField("IKE (truncated)", "", o, len, FieldKind.Warning));
            return;
        }
        ulong ispi = U64(d, o), rspi = U64(d, o + 8);
        byte next = d[o + 16];
        int major = d[o + 17] >> 4, minor = d[o + 17] & 0xF;
        byte exch = d[o + 18], flags = d[o + 19];
        uint msgId = U32(d, o + 20), length = U32(d, o + 24);
        bool response = major == 2 ? (flags & 0x20) != 0 : rspi != 0;
        string exchName = Names.IkeExchange(exch, major);

        var ike = new PacketField($"Internet Key Exchange v{major}", $"{exchName} {(response ? "response" : "request")}", o, len, FieldKind.Layer);
        layers.Add(ike);
        ike.Add("Initiator SPI", $"{ispi:x16}", o, 8);
        ike.Add("Responder SPI", $"{rspi:x16}", o + 8, 8);
        ike.Add("Next payload", Names.IkePayload(next), o + 16, 1);
        ike.Add("Version", $"{major}.{minor}", o + 17, 1);
        ike.Add("Exchange type", $"{exchName} ({exch})", o + 18, 1);
        var fl = ike.Add("Flags", $"0x{flags:X2}", o + 19, 1);
        if (major == 2)
        {
            fl.Add("Initiator", (flags & 0x08) != 0 ? "Set (sent by the original initiator)" : "Not set", o + 19, 1);
            fl.Add("Response", (flags & 0x20) != 0 ? "Set" : "Not set (request)", o + 19, 1);
        }
        else
        {
            fl.Add("Encryption", (flags & 0x01) != 0 ? "Set – payloads after the header are encrypted" : "Not set", o + 19, 1);
        }
        ike.Add("Message ID", $"0x{msgId:X8}", o + 20, 4);
        ike.Add("Length", length.ToString(), o + 24, 4);

        r.Diagrams.Add(new HeaderDiagram($"IKEv{major} header (RFC {(major == 2 ? "7296" : "2408")})", o)
            .Cell(0, 64, "IKE SA Initiator's SPI", $"{ispi:x16}")
            .Cell(64, 64, "IKE SA Responder's SPI", $"{rspi:x16}")
            .Cell(128, 8, "Next Payload", next.ToString())
            .Cell(136, 4, "MjVer", major.ToString())
            .Cell(140, 4, "MnVer", minor.ToString())
            .Cell(144, 8, "Exchange Type", exch.ToString())
            .Cell(152, 8, "Flags", Bits(flags, 8))
            .Cell(160, 32, "Message ID", $"0x{msgId:X8}")
            .Cell(192, 32, "Length", length.ToString()));

        var f = ctx.Findings;
        f.Family = $"IKEv{major}";
        f.Version = $"IKEv{major} {exchName}";

        int p = o + 28;
        int end = Math.Min(o + (int)Math.Min(length, (uint)len), d.Length);
        var payloadNames = new List<string>();
        if (major == 1 && (flags & 1) != 0)
        {
            ike.Add("Encrypted payloads", $"{end - p} bytes", p, end - p, FieldKind.Security);
            payloadNames.Add("encrypted");
            next = 0;
        }
        while (next != 0 && p + 4 <= end)
        {
            byte type = next;
            next = d[p];
            int plen = U16(d, p + 2);
            if (plen < 4) break;
            int avail = Math.Min(plen, end - p);
            var pl = ike.Add($"Payload: {Names.IkePayload(type)}", $"length {plen}", p, avail);
            payloadNames.Add(Names.IkePayload(type));
            switch (type)
            {
                case 33: DecodeIkeV2Sa(ctx, p + 4, avail - 4, pl, response); break;
                case 1: DecodeIkeV1Sa(ctx, p + 4, avail - 4, pl, rspi != 0); break;
                case 34 when avail >= 8:
                    pl.Value = Names.IkeTransform(4, U16(d, p + 4));
                    pl.Add("DH group", pl.Value, p + 4, 2);
                    pl.Add("Key exchange data", $"{avail - 8} bytes", p + 8, avail - 8);
                    break;
                case 41 when avail >= 8:
                    pl.Value = Names.IkeNotify(U16(d, p + 6));
                    break;
                case 43:
                    pl.Value = Hex(d, p + 4, avail - 4, 16);
                    break;
                case 46 or 53:
                    var state = ctx.Security?.Get(ctx.Packet.Conversation);
                    pl.Add("Encrypted and authenticated data", $"{avail - 4} bytes", p + 4, avail - 4, FieldKind.Security);
                    pl.Secure("Encrypted with", state?.Cipher is { Length: > 0 } c ? c : "the cipher chosen in IKE_SA_INIT");
                    next = 0; // inner payloads are encrypted
                    break;
            }
            p += plen;
        }

        r.Protocol = $"IKEv{major}";
        r.Info = $"{exchName} {(response ? "response" : "request")} MID={msgId} [{string.Join(", ", payloadNames)}]";
    }

    private static void DecodeIkeV2Sa(DecodeContext ctx, int p, int len, PacketField parent, bool response)
    {
        var d = ctx.Data;
        int end = Math.Min(p + len, d.Length);
        var proposals = new List<string>();
        while (p + 8 <= end)
        {
            byte last = d[p];
            int plen = U16(d, p + 2);
            byte num = d[p + 4], proto = d[p + 5], spiSize = d[p + 6], count = d[p + 7];
            var prop = parent.Add($"Proposal #{num}", $"{Names.IpsecProtocol(proto)}, {count} transforms", p, Math.Min(plen, end - p));
            int t = p + 8 + spiSize;
            if (spiSize > 0) prop.Add("SPI", Hex(d, p + 8, spiSize), p + 8, spiSize);
            var parts = new List<string>();
            for (int i = 0; i < count && t + 8 <= end; i++)
            {
                int tlen = U16(d, t + 2);
                byte ttype = d[t + 4];
                ushort tid = U16(d, t + 6);
                string name = Names.IkeTransform(ttype, tid);
                int keyLen = 0;
                for (int a = t + 8; a + 4 <= Math.Min(t + tlen, end);)
                {
                    ushort atype = U16(d, a);
                    if ((atype & 0x7FFF) == 14 && (atype & 0x8000) != 0) keyLen = U16(d, a + 2);
                    a += (atype & 0x8000) != 0 ? 4 : 4 + U16(d, a + 2);
                }
                if (keyLen > 0) name += $" {keyLen}-bit";
                prop.Add(Names.IkeTransformType(ttype), name, t, Math.Min(tlen, end - t), ttype == 1 ? FieldKind.Security : FieldKind.Field);
                if (ttype != 5) parts.Add(name);
                if (tlen < 8) break;
                t += tlen;
            }
            proposals.Add(string.Join(", ", parts));
            prop.Value = string.Join(", ", parts);
            if (plen < 8 || last == 0) break;
            p += plen;
        }

        var f = ctx.Findings;
        if (response && proposals.Count == 1)
        {
            f.Cipher = proposals[0];
            f.Negotiated = true;
            parent.Secure("Chosen by responder", proposals[0]);
        }
        else if (proposals.Count > 0)
        {
            f.Detail = "Initiator offers: " + string.Join(" | ", proposals.Take(4));
        }
        parent.Value = response ? "chosen proposal" : $"{proposals.Count} proposal(s) offered";
    }

    private static void DecodeIkeV1Sa(DecodeContext ctx, int p, int len, PacketField parent, bool responder)
    {
        var d = ctx.Data;
        int end = Math.Min(p + len, d.Length);
        if (p + 8 > end) return;
        parent.Add("Domain of interpretation", U32(d, p) == 1 ? "IPsec" : U32(d, p).ToString(), p, 4);
        p += 8;
        var transforms = new List<string>();
        if (p + 8 > end) return;
        int plen = U16(d, p + 2);
        byte spiSize = d[p + 6], count = d[p + 7];
        var prop = parent.Add($"Proposal #{d[p + 4]}", $"{Names.IpsecProtocol(d[p + 5])}, {count} transforms", p, Math.Min(plen, end - p));
        int t = p + 8 + spiSize;
        for (int i = 0; i < count && t + 8 <= end; i++)
        {
            int tlen = U16(d, t + 2);
            string enc = "", hash = "", group = "";
            int keyLen = 0;
            for (int a = t + 8; a + 4 <= Math.Min(t + tlen, end);)
            {
                ushort atype = U16(d, a);
                bool tv = (atype & 0x8000) != 0;
                int value = tv ? U16(d, a + 2) : 0;
                switch (atype & 0x7FFF)
                {
                    case 1: enc = Names.IkeV1Encryption(value); break;
                    case 2: hash = Names.IkeV1Hash(value); break;
                    case 4: group = Names.IkeTransform(4, (ushort)value); break;
                    case 14: keyLen = value; break;
                }
                a += tv ? 4 : 4 + U16(d, a + 2);
            }
            string text = string.Join(", ", new[] { enc + (keyLen > 0 ? $" {keyLen}-bit" : ""), hash, group }.Where(s => s.Trim().Length > 0));
            prop.Add($"Transform #{d[t + 4]}", text, t, Math.Min(tlen, end - t), FieldKind.Security);
            transforms.Add(text);
            if (tlen < 8) break;
            t += tlen;
        }
        var f = ctx.Findings;
        if (responder && transforms.Count == 1)
        {
            f.Cipher = transforms[0];
            f.Negotiated = true;
        }
        else if (transforms.Count > 0)
        {
            f.Detail = "Offered: " + string.Join(" | ", transforms.Take(4));
        }
    }

    /// <summary>UDP 4500: IKE behind a non-ESP marker, a NAT keep-alive, or ESP in UDP.</summary>
    public static void DecodeNatT(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        if (len == 1 && d[o] == 0xFF)
        {
            layers.Add(new PacketField("NAT-T keep-alive", "0xFF", o, 1, FieldKind.Layer));
            ctx.Result.Protocol = "NAT-T";
            ctx.Result.Info = "NAT-keepalive";
            return;
        }
        if (len >= 4 && U32(d, o) == 0)
        {
            var marker = new PacketField("UDP-encapsulated IKE (RFC 3948)", "non-ESP marker", o, 4, FieldKind.Layer);
            layers.Add(marker);
            DecodeIke(ctx, o + 4, len - 4, layers);
            return;
        }
        layers.Add(new PacketField("UDP-encapsulated ESP (NAT traversal, RFC 3948)", "", o, len, FieldKind.Info));
        DecodeEsp(ctx, o, len, layers);
    }

    // ---- WireGuard -------------------------------------------------------------------------------

    public static bool LooksLikeWireGuard(byte[] d, int o, int len)
    {
        if (len < 32 || !Has(d, o, 4) || d[o + 1] != 0 || d[o + 2] != 0 || d[o + 3] != 0) return false;
        return d[o] switch
        {
            1 => len == 148,
            2 => len == 92,
            3 => len == 64,
            4 => len >= 32 && len % 16 == 0,
            _ => false
        };
    }

    public static void DecodeWireGuard(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        byte type = d[o];
        string name = type switch
        {
            1 => "Handshake Initiation",
            2 => "Handshake Response",
            3 => "Cookie Reply",
            _ => "Transport Data"
        };
        var wg = new PacketField("WireGuard", name, o, len, FieldKind.Layer);
        layers.Add(wg);
        wg.Add("Type", $"{type} ({name})", o, 1);
        wg.Add("Reserved", "000000", o + 1, 3);
        var diag = new HeaderDiagram("WireGuard message", o).Cell(0, 8, "Type", type.ToString()).Cell(8, 24, "Reserved", "0");
        switch (type)
        {
            case 1:
                wg.Add("Sender index", $"0x{U32LE(d, o + 4):X8}", o + 4, 4);
                wg.Add("Unencrypted ephemeral (Curve25519)", Hex(d, o + 8, 32), o + 8, 32);
                wg.Add("Encrypted static key (ChaCha20-Poly1305)", Hex(d, o + 40, 48), o + 40, 48, FieldKind.Security);
                wg.Add("Encrypted timestamp (TAI64N)", Hex(d, o + 88, 28), o + 88, 28, FieldKind.Security);
                wg.Add("MAC1 (BLAKE2s)", Hex(d, o + 116, 16), o + 116, 16);
                wg.Add("MAC2", Hex(d, o + 132, 16), o + 132, 16);
                diag.Cell(32, 32, "Sender Index", $"0x{U32LE(d, o + 4):X8}").Cell(64, 256, "Unencrypted Ephemeral", "32 bytes")
                    .Cell(320, 384, "Encrypted Static", "48 bytes").Cell(704, 224, "Encrypted Timestamp", "28 bytes")
                    .Cell(928, 128, "MAC1", "").Cell(1056, 128, "MAC2", "");
                break;
            case 2:
                wg.Add("Sender index", $"0x{U32LE(d, o + 4):X8}", o + 4, 4);
                wg.Add("Receiver index", $"0x{U32LE(d, o + 8):X8}", o + 8, 4);
                wg.Add("Unencrypted ephemeral (Curve25519)", Hex(d, o + 12, 32), o + 12, 32);
                wg.Add("Encrypted empty (ChaCha20-Poly1305 tag)", Hex(d, o + 44, 16), o + 44, 16, FieldKind.Security);
                wg.Add("MAC1", Hex(d, o + 60, 16), o + 60, 16);
                wg.Add("MAC2", Hex(d, o + 76, 16), o + 76, 16);
                break;
            case 3:
                wg.Add("Receiver index", $"0x{U32LE(d, o + 4):X8}", o + 4, 4);
                wg.Add("Nonce (XChaCha20)", Hex(d, o + 8, 24), o + 8, 24);
                wg.Add("Encrypted cookie", Hex(d, o + 32, 32), o + 32, 32, FieldKind.Security);
                break;
            default:
                wg.Add("Receiver index", $"0x{U32LE(d, o + 4):X8}", o + 4, 4);
                wg.Add("Counter (nonce)", U64LE(d, o + 8).ToString(), o + 8, 8);
                wg.Add("Encrypted packet (ChaCha20-Poly1305)", $"{len - 16} bytes{(len == 32 ? " – keep-alive" : "")}", o + 16, len - 16, FieldKind.Security);
                diag.Cell(32, 32, "Receiver Index", $"0x{U32LE(d, o + 4):X8}").Cell(64, 64, "Counter", U64LE(d, o + 8).ToString())
                    .Cell(128, 64, "Encrypted encapsulated packet", $"{len - 16} bytes");
                break;
        }
        ctx.Result.Diagrams.Add(diag);
        var f = ctx.Findings;
        f.Family = "WireGuard";
        f.Version = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
        f.Cipher = "ChaCha20-Poly1305 (fixed by the protocol)";
        f.Negotiated = true;
        f.Detail = "Curve25519 key exchange, BLAKE2s hash";
        ctx.Result.Protocol = "WireGuard";
        ctx.Result.Info = name + (type == 4 ? $", counter={U64LE(d, o + 8)}" : "");
    }

    // ---- OpenVPN ---------------------------------------------------------------------------------

    public static void DecodeOpenVpn(DecodeContext ctx, int o, int len, List<PacketField> layers, bool tcp)
    {
        var d = ctx.Data;
        var layer = new PacketField("OpenVPN", "", o, len, FieldKind.Layer);
        layers.Add(layer);
        if (tcp)
        {
            if (len < 3) return;
            layer.Add("Packet length", U16(d, o).ToString(), o, 2);
            o += 2;
            len -= 2;
        }
        int opcode = d[o] >> 3, keyId = d[o] & 7;
        string op = opcode switch
        {
            1 => "P_CONTROL_HARD_RESET_CLIENT_V1",
            2 => "P_CONTROL_HARD_RESET_SERVER_V1",
            3 => "P_CONTROL_SOFT_RESET_V1",
            4 => "P_CONTROL_V1",
            5 => "P_ACK_V1",
            6 => "P_DATA_V1",
            7 => "P_CONTROL_HARD_RESET_CLIENT_V2",
            8 => "P_CONTROL_HARD_RESET_SERVER_V2",
            9 => "P_DATA_V2",
            10 => "P_CONTROL_HARD_RESET_CLIENT_V3",
            11 => "P_CONTROL_WKC_V1",
            _ => $"opcode {opcode}"
        };
        layer.Value = op;
        layer.Add("Opcode / key ID", $"{op}, key {keyId}", o, 1);
        var f = ctx.Findings;
        f.Family = "OpenVPN";
        ctx.Result.Protocol = "OpenVPN";
        ctx.Result.Info = op;

        if (opcode is 6 or 9)
        {
            int hdr = opcode == 9 ? 4 : 1;
            if (opcode == 9) layer.Add("Peer ID", U24(d, o + 1).ToString(), o + 1, 3);
            layer.Add("Encrypted data channel packet", $"{len - hdr} bytes", o + hdr, len - hdr, FieldKind.Security);
            layer.Secure("Data channel cipher", "negotiated over the TLS control channel (OpenVPN 2.5+ default: AES-256-GCM, also AES-128-GCM or ChaCha20-Poly1305)");
            f.Cipher ??= "data channel: AES-256-GCM (OpenVPN default, negotiated)";
            return;
        }

        layer.Add("Session ID", Hex(d, o + 1, 8), o + 1, 8);
        // Try the plain layout, then with tls-auth HMAC-SHA1 (20) / HMAC-SHA256 (32) + replay id (8).
        foreach (int auth in new[] { 0, 28, 40 })
        {
            int p = o + 9 + auth;
            if (!Has(d, p, 1)) break;
            int acks = d[p];
            if (acks > 8) continue;
            int q = p + 1 + acks * 4 + (acks > 0 ? 8 : 0);
            if (opcode != 5) q += 4; // message packet-id
            if (opcode == 5 || q >= o + len) { if (auth == 0) layer.Add("ACK", $"{acks} packet-id(s)", p, 1 + acks * 4); break; }
            if (TlsDecoder.LooksLikeTls(d, q, o + len - q))
            {
                if (auth > 0) layer.Add("tls-auth HMAC + replay protection", $"{auth} bytes", o + 9, auth);
                layer.Add("ACK array length", acks.ToString(), p, 1);
                TlsDecoder.DecodeRecords(ctx, q, o + len - q, layer.Children, dtls: false);
                f.Family = "OpenVPN";
                if (f.Cipher != null) f.Cipher = "control channel " + f.Cipher;
                ctx.Result.Protocol = "OpenVPN";
                ctx.Result.Info = op + " – " + ctx.Result.Info;
                return;
            }
            if (opcode is 7 or 8 or 10 && auth == 0) { layer.Add("Control payload", $"{o + len - p} bytes", p, o + len - p); break; }
        }
        if (opcode is 4 or 11)
        {
            layer.Add("Control channel payload", "encrypted (tls-crypt: AES-256-CTR + HMAC-SHA256 with a pre-shared key) or TLS continuation",
                o + 9, len - 9, FieldKind.Security);
            f.Detail ??= "tls-crypt or continuation of the TLS control channel";
        }
    }

    // ---- L2TP ------------------------------------------------------------------------------------

    public static void DecodeL2tp(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        if (len < 6) return;
        ushort flags = U16(d, o);
        bool control = (flags & 0x8000) != 0, hasLen = (flags & 0x4000) != 0;
        int version = flags & 0xF;
        var l2 = new PacketField($"Layer 2 Tunneling Protocol v{version}", control ? "Control message" : "Data message", o, len, FieldKind.Layer);
        layers.Add(l2);
        l2.Add("Flags", $"0x{flags:X4}  {(control ? "Type=control" : "Type=data")}{(hasLen ? ", Length" : "")}", o, 2);
        int p = o + 2;
        if (hasLen) { l2.Add("Length", U16(d, p).ToString(), p, 2); p += 2; }
        l2.Add("Tunnel ID", U16(d, p).ToString(), p, 2);
        l2.Add("Session ID", U16(d, p + 2).ToString(), p + 2, 2);
        l2.Secure("Encryption", "none – L2TP is not encrypted by itself; L2TP/IPsec VPNs carry it inside ESP");
        ctx.Findings.Family = "L2TP";
        ctx.Findings.Cleartext = true;
        ctx.Result.Protocol = "L2TP";
        ctx.Result.Info = l2.Value + $", tunnel {U16(d, p)}, session {U16(d, p + 2)}";
    }

    // ---- GRE / PPTP ------------------------------------------------------------------------------

    public static void DecodeGre(DecodeContext ctx, int o, int len, List<PacketField>? layers = null)
    {
        var d = ctx.Data;
        var r = ctx.Result;
        layers ??= r.Layers;
        if (len < 4 || !Has(d, o, 4)) return;
        ushort flags = U16(d, o), proto = U16(d, o + 2);
        int ver = flags & 7;
        bool c = (flags & 0x8000) != 0, k = (flags & 0x2000) != 0, s = (flags & 0x1000) != 0, a = (flags & 0x0080) != 0;
        string protoName = proto switch
        {
            0x0800 => "IPv4", 0x86DD => "IPv6", 0x880B => "PPP (PPTP)", 0x6558 => "Transparent Ethernet bridging", 0x8847 => "MPLS",
            _ => $"0x{proto:X4}"
        };
        var gre = new PacketField("Generic Routing Encapsulation", $"{protoName}{(ver == 1 ? ", enhanced GRE (PPTP)" : "")}", o, len, FieldKind.Layer);
        layers.Add(gre);
        gre.Add("Flags and version", $"0x{flags:X4} {(c ? "C " : "")}{(k ? "K " : "")}{(s ? "S " : "")}{(a ? "A " : "")}ver {ver}", o, 2);
        gre.Add("Protocol type", protoName, o + 2, 2);
        var diag = new HeaderDiagram("GRE header (RFC 2784 / 2637)", o)
            .Cell(0, 1, "C", c ? "1" : "0").Cell(1, 1, "R", "0").Cell(2, 1, "K", k ? "1" : "0").Cell(3, 1, "S", s ? "1" : "0")
            .Cell(4, 4, "Rsvd", "").Cell(8, 1, "A", a ? "1" : "0").Cell(9, 4, "Flags", "").Cell(13, 3, "Ver", ver.ToString())
            .Cell(16, 16, "Protocol Type", $"0x{proto:X4}");
        int p = o + 4, bit = 32;
        if (c) { gre.Add("Checksum", $"0x{U16(d, p):X4}", p, 4); diag.Cell(bit, 32, "Checksum / Reserved", $"0x{U16(d, p):X4}"); p += 4; bit += 32; }
        if (k)
        {
            if (ver == 1)
            {
                gre.Add("Payload length", U16(d, p).ToString(), p, 2);
                gre.Add("Call ID", U16(d, p + 2).ToString(), p + 2, 2);
                diag.Cell(bit, 16, "Payload Length", U16(d, p).ToString()).Cell(bit + 16, 16, "Call ID", U16(d, p + 2).ToString());
            }
            else
            {
                gre.Add("Key", $"0x{U32(d, p):X8}", p, 4);
                diag.Cell(bit, 32, "Key", $"0x{U32(d, p):X8}");
            }
            p += 4; bit += 32;
        }
        if (s) { gre.Add("Sequence number", U32(d, p).ToString(), p, 4); diag.Cell(bit, 32, "Sequence Number", U32(d, p).ToString()); p += 4; bit += 32; }
        if (a && ver == 1) { gre.Add("Acknowledgment number", U32(d, p).ToString(), p, 4); diag.Cell(bit, 32, "Acknowledgment Number", U32(d, p).ToString()); p += 4; }
        r.Diagrams.Add(diag);
        r.Protocol = "GRE";
        r.Info = $"GRE {protoName}";
        r.PayloadOffset = p;
        r.PayloadLength = Math.Max(0, o + len - p);
        int inner = o + len - p;
        if (inner <= 0) return;

        if (proto == 0x880B)
        {
            int q = p;
            if (Has(d, q, 2) && d[q] == 0xFF && d[q + 1] == 0x03) q += 2;
            ushort pppProto = (d[q] & 1) != 0 ? d[q] : U16(d, q);
            int pppHdr = (d[q] & 1) != 0 ? 1 : 2;
            string pppName = pppProto switch
            {
                0x00FD => "Compressed datagram (MPPE encrypted)",
                0x0021 => "IPv4 (not encrypted!)",
                0xC021 => "LCP",
                0x8021 => "IPCP",
                0x80FD => "CCP (MPPE negotiation)",
                0xC223 => "CHAP",
                0xC227 => "EAP",
                _ => $"0x{pppProto:X4}"
            };
            var ppp = gre.Add("Point-to-Point Protocol", pppName, p, inner);
            ppp.Add("Protocol", pppName, q, pppHdr);
            ctx.Findings.Family = "PPTP";
            if (pppProto == 0x00FD)
            {
                ppp.Add("Encrypted payload", $"{o + len - q - pppHdr} bytes", q + pppHdr, o + len - q - pppHdr, FieldKind.Security);
                ppp.Secure("Encryption", "MPPE – RC4 with 40/56/128-bit keys (considered broken, do not use PPTP)");
                ctx.Findings.Cipher = "MPPE RC4 (broken)";
                ctx.Findings.Negotiated = true;
            }
            r.Protocol = "PPTP";
            r.Info = $"PPP {pppName}";
            return;
        }
        if (proto is 0x0800 or 0x86DD)
        {
            var innerBytes = d.AsSpan(p, Math.Min(inner, d.Length - p)).ToArray();
            var sub = PacketDecoder.Decode(new CapturedPacket(0, ctx.Packet.Timestamp, innerBytes, innerBytes.Length, ctx.Packet.Outbound, ctx.Packet.Conversation));
            var enc = gre.Add("Encapsulated packet", $"{sub.Source} → {sub.Destination} {sub.Protocol}", p, inner);
            foreach (var l in sub.Layers.Where(l => l.Name != "Security / encryption"))
            {
                QuicDecoder.SetBuffer(l, innerBytes);
                enc.Children.Add(l);
            }
            enc.Secure("Encryption", "none – plain GRE does not encrypt the tunnelled packet");
            ctx.Findings.Family = "GRE";
            ctx.Findings.Cleartext = true;
            r.Info = $"GRE: {sub.Source} → {sub.Destination} {sub.Protocol} {sub.Info}";
        }
    }
}
