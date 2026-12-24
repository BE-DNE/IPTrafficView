using static IPTrafficView.Decoding.Bytes;

namespace IPTrafficView.Decoding;

/// <summary>Application layer dispatch and decoders: DNS, HTTP, SSH, SMB2/3, NTP and generic data.</summary>
internal static class AppDecoders
{
    private static readonly string[] HttpMethods = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "HTTP/1."];

    /// <summary>Ports where readable text means credentials or data travel unencrypted.</summary>
    private static readonly HashSet<int> CleartextPorts = [21, 23, 25, 80, 110, 143, 389, 8080, 5985];

    public static void DecodeTcpPayload(DecodeContext ctx, int o, int len)
    {
        var d = ctx.Data;
        var layers = ctx.Result.Layers;

        if (ctx.IsPort(445) || ctx.IsPort(139))
            DecodeSmb(ctx, o, len, layers);
        else if (ctx.IsPort(53) && len > 2)
            DecodeDns(ctx, o + 2, len - 2, layers, tcpLength: U16(d, o));
        else if (ctx.IsPort(1194))
            VpnDecoders.DecodeOpenVpn(ctx, o, len, layers, tcp: true);
        else if (TlsDecoder.LooksLikeTls(d, o, len))
            TlsDecoder.DecodeRecords(ctx, o, len, layers, dtls: false);
        else if (StartsWith(d, o, len, "SSH-") || ctx.IsPort(22))
            DecodeSsh(ctx, o, len, layers);
        else if (HttpMethods.Any(m => StartsWith(d, o, len, m)))
            DecodeHttp(ctx, o, len, layers);
        else
            DecodeData(ctx, o, len, layers);
    }

    public static void DecodeUdpPayload(DecodeContext ctx, int o, int len)
    {
        var d = ctx.Data;
        var layers = ctx.Result.Layers;
        if (ctx.IsPort(53) || ctx.IsPort(5353) || ctx.IsPort(5355))
            DecodeDns(ctx, o, len, layers, null);
        else if (ctx.IsPort(4500))
            VpnDecoders.DecodeNatT(ctx, o, len, layers);
        else if (ctx.IsPort(500))
            VpnDecoders.DecodeIke(ctx, o, len, layers);
        else if (ctx.IsPort(1194))
            VpnDecoders.DecodeOpenVpn(ctx, o, len, layers, tcp: false);
        else if (ctx.IsPort(1701))
            VpnDecoders.DecodeL2tp(ctx, o, len, layers);
        else if (VpnDecoders.LooksLikeWireGuard(d, o, len))
            VpnDecoders.DecodeWireGuard(ctx, o, len, layers);
        else if (TlsDecoder.LooksLikeDtls(d, o, len))
            TlsDecoder.DecodeRecords(ctx, o, len, layers, dtls: true);
        else if (QuicDecoder.LooksLikeQuicLong(d, o, len) || (ctx.IsPort(443) && QuicDecoder.LooksLikeQuicShort(d, o, len)))
            QuicDecoder.Decode(ctx, o, len, layers);
        else if (ctx.IsPort(123) && len >= 48)
            DecodeNtp(ctx, o, len, layers);
        else
            DecodeData(ctx, o, len, layers);
    }

    // ---- Generic data / cleartext ----------------------------------------------------------------

    private static void DecodeData(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        bool text = LooksLikeText(d, o, len);
        var data = new PacketField("Data", $"{len} bytes", o, len, FieldKind.Layer);
        layers.Add(data);
        var state = ctx.Security?.Get(ctx.Packet.Conversation);
        if (text)
        {
            string preview = Ascii(d, o, Math.Min(len, 120));
            data.Add("Text", preview, o, Math.Min(len, 120));
            int port = Math.Min(ctx.SourcePort, ctx.DestinationPort);
            bool known = CleartextPorts.Contains(ctx.SourcePort) || CleartextPorts.Contains(ctx.DestinationPort);
            data.Secure("Encryption", known ? $"NONE – cleartext {Names.Service(ctx.SourcePort) ?? Names.Service(ctx.DestinationPort)} traffic is readable"
                                            : "none detected – payload is readable text");
            ctx.Findings.Cleartext = true;
            ctx.Findings.Family ??= "Cleartext";
            ctx.AddInfo($"\"{Ascii(d, o, Math.Min(len, 40)).Replace("..", ".")}\"");
        }
        else if (state != null && !state.IsEmpty && !state.Cleartext)
        {
            data.Secure("Encrypted continuation", $"{state.Family} {state.Cipher}".Trim());
            ctx.Result.Protocol = state.Family ?? ctx.Result.Protocol;
            ctx.AddInfo("continuation (encrypted)");
        }
        else
        {
            data.Info("Entropy", EntropyText(d, o, len));
        }
    }

    /// <summary>Shannon entropy in bits per byte: ~8 suggests encrypted or compressed data.</summary>
    internal static string EntropyText(byte[] d, int o, int len)
    {
        len = Math.Min(len, d.Length - o);
        if (len < 16) return "too short to tell";
        Span<int> counts = stackalloc int[256];
        for (int i = 0; i < len; i++) counts[d[o + i]]++;
        double h = 0;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            double p = (double)c / len;
            h -= p * Math.Log2(p);
        }
        double max = Math.Log2(Math.Min(256, len));
        string verdict = h >= max * 0.9 ? "looks encrypted or compressed" : h < 5 ? "structured / readable data" : "mixed";
        return $"{h:0.00} bits/byte – {verdict}";
    }

    // ---- DNS -------------------------------------------------------------------------------------

    private static void DecodeDns(DecodeContext ctx, int o, int len, List<PacketField> layers, int? tcpLength)
    {
        var d = ctx.Data;
        if (len < 12 || !Has(d, o, 12)) { DecodeData(ctx, o, len, layers); return; }
        ushort id = U16(d, o), flags = U16(d, o + 2);
        int qd = U16(d, o + 4), an = U16(d, o + 6), ns = U16(d, o + 8), ar = U16(d, o + 10);
        bool response = (flags & 0x8000) != 0;
        int rcode = flags & 0xF;
        string name = ctx.IsPort(5353) ? "Multicast DNS" : ctx.IsPort(5355) ? "Link-local Multicast Name Resolution" : "Domain Name System";
        var dns = new PacketField(name, response ? "response" : "query", o - (tcpLength.HasValue ? 2 : 0), len + (tcpLength.HasValue ? 2 : 0), FieldKind.Layer);
        layers.Add(dns);
        if (tcpLength.HasValue) dns.Add("Length (TCP)", tcpLength.Value.ToString(), o - 2, 2);
        dns.Add("Transaction ID", $"0x{id:X4}", o, 2);
        var fl = dns.Add("Flags", $"0x{flags:X4} {(response ? "Standard query response" : "Standard query")}{(response ? ", " + Names.DnsRcode(rcode) : "")}", o + 2, 2);
        fl.Add("Response", response ? "Message is a response" : "Message is a query", o + 2, 1);
        fl.Add("Opcode", ((flags >> 11) & 0xF).ToString(), o + 2, 1);
        if (response) fl.Add("Authoritative", (flags & 0x0400) != 0 ? "Yes" : "No", o + 2, 1);
        fl.Add("Truncated", (flags & 0x0200) != 0 ? "Yes" : "No", o + 2, 1);
        fl.Add("Recursion desired", (flags & 0x0100) != 0 ? "Yes" : "No", o + 3, 1);
        if (response) fl.Add("Reply code", Names.DnsRcode(rcode), o + 3, 1);
        dns.Add("Questions", qd.ToString(), o + 4, 2);
        dns.Add("Answer RRs", an.ToString(), o + 6, 2);
        dns.Add("Authority RRs", ns.ToString(), o + 8, 2);
        dns.Add("Additional RRs", ar.ToString(), o + 10, 2);

        ctx.Result.Diagrams.Add(new HeaderDiagram("DNS header (RFC 1035)", o)
            .Cell(0, 16, "ID", $"0x{id:X4}")
            .Cell(16, 1, "QR", response ? "1" : "0")
            .Cell(17, 4, "Opcode", ((flags >> 11) & 0xF).ToString())
            .Cell(21, 1, "AA", ((flags >> 10) & 1).ToString())
            .Cell(22, 1, "TC", ((flags >> 9) & 1).ToString())
            .Cell(23, 1, "RD", ((flags >> 8) & 1).ToString())
            .Cell(24, 1, "RA", ((flags >> 7) & 1).ToString())
            .Cell(25, 3, "Z", ((flags >> 4) & 7).ToString())
            .Cell(28, 4, "RCODE", rcode.ToString())
            .Cell(32, 16, "QDCOUNT", qd.ToString())
            .Cell(48, 16, "ANCOUNT", an.ToString())
            .Cell(64, 16, "NSCOUNT", ns.ToString())
            .Cell(80, 16, "ARCOUNT", ar.ToString()));

        int p = o + 12, end = Math.Min(o + len, d.Length);
        var infos = new List<string>();
        if (qd > 0)
        {
            var qs = dns.Add("Queries", "", p, 0);
            for (int i = 0; i < qd && p < end; i++)
            {
                int start = p;
                string qname = ReadName(d, o, ref p, end);
                ushort qtype = U16(d, p), qclass = U16(d, p + 2);
                p += 4;
                qs.Add(qname, $"type {Names.DnsType(qtype)}, class {(qclass & 0x7FFF) switch { 1 => "IN", _ => qclass.ToString() }}", start, p - start);
                infos.Add($"{Names.DnsType(qtype)} {qname}");
            }
            qs.Length = p - qs.Offset;
        }
        int records = an + ns + ar;
        if (records > 0)
        {
            var answers = dns.Add("Answers", "", p, 0);
            for (int i = 0; i < records && p + 10 <= end; i++)
            {
                int start = p;
                string rname = ReadName(d, o, ref p, end);
                ushort type = U16(d, p);
                uint ttl = U32(d, p + 4);
                int rdLen = U16(d, p + 8);
                p += 10;
                string value = type switch
                {
                    1 when rdLen == 4 => new System.Net.IPAddress(d.AsSpan(p, 4)).ToString(),
                    28 when rdLen == 16 => new System.Net.IPAddress(d.AsSpan(p, 16)).ToString(),
                    5 or 2 or 12 => ReadNameAt(d, o, p, end),
                    16 => Latin1(d, p + 1, Math.Min(rdLen - 1, d[p])),
                    41 => $"EDNS0, UDP payload size {U16(d, p - 8)}",
                    _ => $"{rdLen} bytes"
                };
                string section = i < an ? "Answer" : i < an + ns ? "Authority" : "Additional";
                answers.Add($"{section}: {(rname.Length == 0 ? "<root>" : rname)}", $"{Names.DnsType(type)} {value}{(type == 41 ? "" : $" (TTL {ttl}s)")}", start, p - start + rdLen);
                if (i < an) infos.Add($"{Names.DnsType(type)} {value}");
                p += rdLen;
            }
            answers.Length = Math.Min(p, end) - answers.Offset;
        }

        dns.Secure("Encryption", "NONE – classic DNS is cleartext (use DNS-over-HTTPS/TLS to hide queries)");
        ctx.Findings.Family = "DNS";
        ctx.Findings.Cleartext = true;
        ctx.Result.Protocol = name == "Domain Name System" ? "DNS" : name == "Multicast DNS" ? "mDNS" : "LLMNR";
        ctx.Result.Info = $"{(response ? "Response" : "Query")} 0x{id:X4} {string.Join(", ", infos.Take(4))}{(response && rcode != 0 ? " " + Names.DnsRcode(rcode) : "")}";
    }

    private static string ReadNameAt(byte[] d, int msgStart, int p, int end) => ReadName(d, msgStart, ref p, end);

    private static string ReadName(byte[] d, int msgStart, ref int p, int end)
    {
        var labels = new List<string>();
        int jumps = 0;
        int pos = p;
        bool jumped = false;
        while (pos < end && jumps < 16)
        {
            int l = d[pos];
            if (l == 0) { pos++; break; }
            if ((l & 0xC0) == 0xC0)
            {
                if (pos + 1 >= end) break;
                int ptr = ((l & 0x3F) << 8) | d[pos + 1];
                if (!jumped) p = pos + 2;
                jumped = true;
                pos = msgStart + ptr;
                jumps++;
                continue;
            }
            labels.Add(Latin1(d, pos + 1, l));
            pos += 1 + l;
        }
        if (!jumped) p = pos;
        return string.Join('.', labels);
    }

    // ---- HTTP ------------------------------------------------------------------------------------

    private static void DecodeHttp(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        int end = Math.Min(o + len, d.Length);
        var http = new PacketField("Hypertext Transfer Protocol", "", o, end - o, FieldKind.Layer);
        layers.Add(http);
        int p = o;
        string first = "";
        while (p < end)
        {
            int eol = Array.IndexOf(d, (byte)'\n', p, end - p);
            int lineEnd = eol < 0 ? end : eol + 1;
            string line = Latin1(d, p, lineEnd - p).TrimEnd('\r', '\n');
            if (line.Length == 0)
            {
                http.Add("End of headers", "\\r\\n", p, lineEnd - p);
                p = lineEnd;
                break;
            }
            if (first.Length == 0) first = line;
            int colon = line.IndexOf(':');
            if (colon > 0 && p != o)
                http.Add(line[..colon], line[(colon + 1)..].Trim(), p, lineEnd - p);
            else
                http.Add(line, "", p, lineEnd - p);
            p = lineEnd;
        }
        if (p < end) http.Add("Body", $"{end - p} bytes", p, end - p);
        http.Value = first;
        http.Secure("Encryption", "NONE – plain HTTP, headers and body are readable (and cookies/credentials too)");
        ctx.Findings.Family = "HTTP";
        ctx.Findings.Cleartext = true;
        ctx.Result.Protocol = "HTTP";
        ctx.Result.Info = first;
    }

    // ---- SSH -------------------------------------------------------------------------------------

    private static readonly string[] KexNames =
    [
        "kex_algorithms", "server_host_key_algorithms",
        "encryption_algorithms_client_to_server", "encryption_algorithms_server_to_client",
        "mac_algorithms_client_to_server", "mac_algorithms_server_to_client",
        "compression_algorithms_client_to_server", "compression_algorithms_server_to_client",
        "languages_client_to_server", "languages_server_to_client"
    ];

    private static void DecodeSsh(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        var ssh = new PacketField("SSH Protocol", "", o, len, FieldKind.Layer);
        layers.Add(ssh);
        ctx.Findings.Family = "SSH";
        ctx.Result.Protocol = "SSH";

        if (StartsWith(d, o, len, "SSH-"))
        {
            int eol = Array.IndexOf(d, (byte)'\n', o, Math.Min(len, d.Length - o));
            string banner = Latin1(d, o, (eol < 0 ? o + len : eol) - o).TrimEnd('\r');
            ssh.Value = banner;
            ssh.Add("Protocol version exchange", banner, o, (eol < 0 ? o + len : eol + 1) - o);
            ctx.Findings.Version = banner;
            ctx.Result.Info = (ctx.FromClient(22) ? "Client: " : "Server: ") + banner;
            int next = eol < 0 ? o + len : eol + 1;
            if (next < o + len) DecodeSshBinary(ctx, next, o + len - next, ssh);
            return;
        }
        DecodeSshBinary(ctx, o, len, ssh);
    }

    private static void DecodeSshBinary(DecodeContext ctx, int o, int len, PacketField ssh)
    {
        var d = ctx.Data;
        if (len < 6) return;
        uint pktLen = U32(d, o);
        byte pad = d[o + 4], msg = d[o + 5];
        bool plausible = pktLen >= 12 && pktLen <= 35000 && pad >= 4 && pad < pktLen && msg is 20 or 21 or 30 or 31 or 1 or 2;
        if (!plausible)
        {
            ssh.Add("Encrypted packet", $"{len} bytes – cipher negotiated in KEXINIT", o, len, FieldKind.Security);
            ctx.Result.Info = "Encrypted packet";
            return;
        }
        var bp = ssh.Add("Binary packet", $"length {pktLen}", o, Math.Min(len, (int)pktLen + 4));
        bp.Add("Packet length", pktLen.ToString(), o, 4);
        bp.Add("Padding length", pad.ToString(), o + 4, 1);
        string msgName = msg switch
        {
            1 => "SSH_MSG_DISCONNECT", 2 => "SSH_MSG_IGNORE", 20 => "SSH_MSG_KEXINIT", 21 => "SSH_MSG_NEWKEYS",
            30 => "Key exchange init (ECDH/DH)", 31 => "Key exchange reply (ECDH/DH)", _ => $"message {msg}"
        };
        bp.Add("Message code", $"{msg} ({msgName})", o + 5, 1);
        ctx.Result.Info = msgName;

        if (msg == 21)
        {
            bp.Secure("NEWKEYS", "everything after this message is encrypted with the negotiated cipher");
            return;
        }
        if (msg != 20) return;

        int p = o + 6;
        bp.Add("Cookie", Hex(d, p, 16), p, 16);
        p += 16;
        int end = Math.Min(o + 4 + (int)pktLen, d.Length);
        var lists = new string[10];
        for (int i = 0; i < 10 && p + 4 <= end; i++)
        {
            int l = (int)U32(d, p);
            string value = Latin1(d, p + 4, Math.Min(l, end - p - 4));
            lists[i] = value;
            bp.Add(KexNames[i], value.Length == 0 ? "(none)" : value, p, 4 + Math.Min(l, end - p - 4), i is 2 or 3 ? FieldKind.Security : FieldKind.Field);
            p += 4 + l;
        }
        ctx.Findings.SshKexInit = lists;
        ctx.Findings.SshFromClient = ctx.FromClient(22) || (ctx.SourcePort > ctx.DestinationPort && !ctx.IsPort(22));
        ctx.Result.Info = $"{msgName} ({(ctx.Findings.SshFromClient == true ? "client" : "server")})";
    }

    // ---- SMB2 / SMB3 -----------------------------------------------------------------------------

    private static void DecodeSmb(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        if (len < 8 || d[o] != 0)
        {
            DecodeData(ctx, o, len, layers);
            return;
        }
        int nbLen = U24(d, o + 1);
        var nb = new PacketField("NetBIOS session service", $"length {nbLen}", o, 4, FieldKind.Layer);
        layers.Add(nb);
        int p = o + 4;
        if (!Has(d, p, 4)) return;

        if (d[p] == 0xFD && StartsWith(d, p + 1, 3, "SMB"))
        {
            var t = new PacketField("SMB3 Transform Header (encrypted message)", "", p, Math.Min(len - 4, d.Length - p), FieldKind.Layer);
            layers.Add(t);
            t.Add("Protocol ID", "0xFD 'SMB'", p, 4);
            t.Add("Signature (AEAD tag)", Hex(d, p + 4, 16), p + 4, 16);
            t.Add("Nonce", Hex(d, p + 20, 16), p + 20, 16);
            t.Add("Original message size", U32LE(d, p + 36).ToString(), p + 36, 4);
            t.Add("Flags", U16LE(d, p + 42) == 1 ? "Encrypted" : $"0x{U16LE(d, p + 42):X4}", p + 42, 2);
            t.Add("Session ID", $"0x{U64LE(d, p + 44):X16}", p + 44, 8);
            t.Add("Encrypted SMB2 message", $"{len - 4 - 52} bytes", p + 52, Math.Max(0, len - 4 - 52), FieldKind.Security);
            var state = ctx.Security?.Get(ctx.Packet.Conversation);
            t.Secure("Cipher", state?.Cipher is { Length: > 0 } c ? c : "AES-128/256-CCM or -GCM (chosen in SMB 3.1.1 NEGOTIATE)");
            ctx.Findings.Family = "SMB3";
            ctx.Result.Protocol = "SMB3";
            ctx.Result.Info = "Encrypted SMB3 message";
            return;
        }
        if (d[p] != 0xFE || !StartsWith(d, p + 1, 3, "SMB"))
        {
            DecodeData(ctx, p, len - 4, layers);
            return;
        }
        ushort cmd = U16LE(d, p + 12);
        uint flags = U32LE(d, p + 16);
        bool response = (flags & 1) != 0;
        var smb = new PacketField("SMB2 Header", $"{Names.Smb2Command(cmd)} {(response ? "Response" : "Request")}", p, 64, FieldKind.Layer);
        layers.Add(smb);
        smb.Add("Protocol ID", "0xFE 'SMB'", p, 4);
        smb.Add("Header length", U16LE(d, p + 4).ToString(), p + 4, 2);
        smb.Add("Status", $"0x{U32LE(d, p + 8):X8}", p + 8, 4);
        smb.Add("Command", Names.Smb2Command(cmd), p + 12, 2);
        smb.Add("Flags", $"0x{flags:X8}{((flags & 8) != 0 ? " Signed" : "")}", p + 16, 4);
        smb.Add("Message ID", U64LE(d, p + 24).ToString(), p + 24, 8);
        smb.Add("Session ID", $"0x{U64LE(d, p + 40):X16}", p + 40, 8);
        ctx.Findings.Family = "SMB";
        ctx.Result.Protocol = "SMB2";
        ctx.Result.Info = $"{Names.Smb2Command(cmd)} {(response ? "Response" : "Request")}";

        int b = p + 64;
        if (cmd == 0 && response && Has(d, b, 64))
        {
            ushort dialect = U16LE(d, b + 4);
            int ctxCount = U16LE(d, b + 6);
            int ctxOffset = (int)U32LE(d, b + 60);
            var neg = smb.Add("Negotiate response", Names.Smb2Dialect(dialect), b, Math.Min(len - 68, d.Length - b));
            neg.Add("Dialect", Names.Smb2Dialect(dialect), b + 4, 2);
            ctx.Findings.Version = Names.Smb2Dialect(dialect);
            ctx.Result.Protocol = dialect >= 0x0300 ? "SMB3" : "SMB2";
            int c = p + ctxOffset;
            for (int i = 0; i < ctxCount && dialect == 0x0311 && Has(d, c, 8); i++)
            {
                ushort type = U16LE(d, c);
                int dl = U16LE(d, c + 2);
                if (type == 2 && dl >= 4)
                {
                    ushort cipher = U16LE(d, c + 10);
                    neg.Add("Encryption capabilities", Names.Smb3Cipher(cipher), c, 8 + dl, FieldKind.Security);
                    ctx.Findings.Cipher = Names.Smb3Cipher(cipher);
                    ctx.Findings.Negotiated = true;
                    ctx.Findings.Family = "SMB3";
                }
                c += 8 + ((dl + 7) & ~7);
            }
            if (dialect is 0x0300 or 0x0302 && ctx.Findings.Cipher == null)
            {
                ctx.Findings.Cipher = "AES-128-CCM (if the share/session requires encryption)";
            }
        }
        if ((flags & 8) != 0) smb.Secure("Signing", "message is signed (integrity), payload is not encrypted");
    }

    // ---- NTP -------------------------------------------------------------------------------------

    private static void DecodeNtp(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        int li = d[o] >> 6, vn = (d[o] >> 3) & 7, mode = d[o] & 7;
        string modeName = mode switch { 1 => "symmetric active", 2 => "symmetric passive", 3 => "client", 4 => "server", 5 => "broadcast", _ => mode.ToString() };
        var ntp = new PacketField("Network Time Protocol", $"NTPv{vn}, {modeName}", o, len, FieldKind.Layer);
        layers.Add(ntp);
        ntp.Add("Leap indicator / version / mode", $"LI {li}, VN {vn}, mode {modeName}", o, 1);
        ntp.Add("Stratum", d[o + 1].ToString(), o + 1, 1);
        ntp.Add("Poll", d[o + 2].ToString(), o + 2, 1);
        ntp.Add("Precision", ((sbyte)d[o + 3]).ToString(), o + 3, 1);
        ntp.Add("Reference ID", d[o + 1] == 1 ? Ascii(d, o + 12, 4) : $"{d[o + 12]}.{d[o + 13]}.{d[o + 14]}.{d[o + 15]}", o + 12, 4);
        ntp.Add("Transmit timestamp", NtpTime(U64(d, o + 40)), o + 40, 8);
        ctx.Result.Protocol = "NTP";
        ctx.Result.Info = $"NTP Version {vn}, {modeName}";
    }

    private static string NtpTime(ulong t)
    {
        if (t == 0) return "(not set)";
        var seconds = t >> 32;
        var fraction = (t & 0xFFFFFFFF) / (double)0x100000000;
        return new DateTime(1900, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(seconds + fraction).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fff");
    }
}
