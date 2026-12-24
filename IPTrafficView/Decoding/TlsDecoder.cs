using static IPTrafficView.Decoding.Bytes;

namespace IPTrafficView.Decoding;

/// <summary>TLS 1.0–1.3 and DTLS record / handshake dissector (ClientHello, ServerHello, alerts, ...).</summary>
internal static class TlsDecoder
{
    public static bool LooksLikeTls(byte[] d, int o, int len) =>
        len >= 5 && Has(d, o, 3) && d[o] is >= 20 and <= 24 && d[o + 1] == 3 && d[o + 2] <= 4;

    public static bool LooksLikeDtls(byte[] d, int o, int len) =>
        len >= 13 && Has(d, o, 3) && d[o] is >= 20 and <= 25 && d[o + 1] == 0xFE && d[o + 2] is 0xFF or 0xFD or 0xFC;

    /// <summary>Decodes one or more TLS (or DTLS) records starting at <paramref name="o"/>.</summary>
    public static void DecodeRecords(DecodeContext ctx, int o, int len, List<PacketField> layers, bool dtls)
    {
        var d = ctx.Data;
        int end = Math.Min(o + len, d.Length);
        int headerLen = dtls ? 13 : 5;
        string family = dtls ? "DTLS" : "TLS";
        var infos = new List<string>();
        ctx.Findings.Family ??= family;

        var layer = new PacketField(dtls ? "Datagram Transport Layer Security" : "Transport Layer Security", "", o, end - o, FieldKind.Layer);
        layers.Add(layer);

        string protocol = family;
        while (o + headerLen <= end)
        {
            byte type = d[o];
            ushort version = U16(d, o + 1);
            int recLen = U16(d, o + headerLen - 2);
            if (type is < 20 or > 25 || (dtls ? (version >> 8) != 0xFE : (version >> 8) != 3))
            {
                layer.Add("Not a TLS record (continuation of a previous segment?)", $"{end - o} bytes", o, end - o, FieldKind.Info);
                break;
            }
            int available = Math.Min(recLen, end - o - headerLen);
            var rec = layer.Add($"{family} record: {Names.TlsContentType(type)}",
                $"{Names.TlsVersion(version)}, length {recLen}{(available < recLen ? $" ({available} in this packet)" : "")}",
                o, headerLen + available);
            rec.Add("Content type", $"{Names.TlsContentType(type)} ({type})", o, 1);
            rec.Add("Version", $"{Names.TlsVersion(version)} (0x{version:X4})", o + 1, 2);
            if (dtls)
            {
                rec.Add("Epoch", U16(d, o + 3).ToString(), o + 3, 2);
                rec.Add("Sequence number", ((ulong)U16(d, o + 5) << 32 | U32(d, o + 7)).ToString(), o + 5, 6);
            }
            rec.Add("Length", recLen.ToString(), o + headerLen - 2, 2);
            int body = o + headerLen;

            switch (type)
            {
                case 22:
                    // After ChangeCipherSpec (TLS 1.2) or in TLS 1.3 after ServerHello, handshake records are encrypted:
                    // the body then does not start with a sensible handshake header.
                    if (available >= 4 && LooksLikeHandshake(d, body, available, dtls))
                    {
                        var names = DecodeHandshakeMessages(ctx, body, available, rec, dtls);
                        infos.AddRange(names);
                    }
                    else
                    {
                        rec.Add("Encrypted handshake message", $"{available} bytes", body, available, FieldKind.Security);
                        infos.Add("Encrypted Handshake Message");
                    }
                    break;
                case 23:
                    rec.Add("Encrypted application data", $"{available} bytes", body, available, FieldKind.Security);
                    infos.Add("Application Data");
                    break;
                case 20:
                    rec.Add("Change cipher spec message", "following records are encrypted", body, available);
                    infos.Add("Change Cipher Spec");
                    break;
                case 21:
                    if (recLen == 2 && available == 2)
                    {
                        string alert = Names.TlsAlert(d[body], d[body + 1]);
                        rec.Add("Alert", alert, body, 2);
                        infos.Add("Alert (" + alert + ")");
                    }
                    else
                    {
                        rec.Add("Encrypted alert", $"{available} bytes", body, available, FieldKind.Security);
                        infos.Add("Encrypted Alert");
                    }
                    break;
                default:
                    rec.Add("Data", $"{available} bytes", body, available);
                    infos.Add(Names.TlsContentType(type));
                    break;
            }
            if (protocol == family) protocol = version == 0x0301 && family == "TLS" ? "TLS" : Names.TlsVersion(version).Replace(" ", "v");
            o = body + recLen;
        }

        layer.Value = string.Join(", ", infos.Distinct());
        ctx.Result.Protocol = ctx.Findings.Version is { } v && v.StartsWith(family) ? v.Replace(" ", "v") : protocol;
        ctx.Result.Info = string.Join(", ", infos.Distinct());
    }

    private static bool LooksLikeHandshake(byte[] d, int o, int len, bool dtls)
    {
        byte t = d[o];
        if (t is not (0 or 1 or 2 or 3 or 4 or 8 or 11 or 12 or 13 or 14 or 15 or 16 or 20 or 24)) return false;
        int msgLen = U24(d, o + 1);
        int header = dtls ? 12 : 4;
        // A plausible length: at most a few bytes more than the record (fragmented across records is rare).
        return msgLen + header <= len + 16384 && (msgLen + header <= len || t is 1 or 2 or 11);
    }

    /// <summary>Decodes handshake messages (also used for QUIC CRYPTO frames). Returns the message names.</summary>
    public static List<string> DecodeHandshakeMessages(DecodeContext ctx, int o, int len, PacketField parent, bool dtls, bool quic = false)
    {
        var d = ctx.Data;
        var names = new List<string>();
        int end = Math.Min(o + len, d.Length);
        int header = dtls ? 12 : 4;
        while (o + header <= end)
        {
            byte type = d[o];
            int msgLen = U24(d, o + 1);
            int body = o + header;
            int available = Math.Min(msgLen, end - body);
            string name = Names.TlsHandshakeType(type);
            var msg = parent.Add($"Handshake: {name}", $"length {msgLen}{(available < msgLen ? $" ({available} in this packet, continues in next)" : "")}",
                o, header + available);
            msg.Add("Handshake type", $"{name} ({type})", o, 1);
            msg.Add("Length", msgLen.ToString(), o + 1, 3);
            if (dtls)
            {
                msg.Add("Message sequence", U16(d, o + 4).ToString(), o + 4, 2);
                msg.Add("Fragment offset", U24(d, o + 6).ToString(), o + 6, 3);
                msg.Add("Fragment length", U24(d, o + 9).ToString(), o + 9, 3);
            }

            string info = name;
            switch (type)
            {
                case 1:
                    DecodeClientHello(ctx, body, available, msg, dtls, quic);
                    if (ctx.Findings.ServerName != null) info += $" (SNI={ctx.Findings.ServerName})";
                    break;
                case 2:
                    DecodeServerHello(ctx, body, available, msg, dtls, quic);
                    break;
                case 11:
                    msg.Add("Certificate chain", $"{available} bytes (readable in TLS 1.2, encrypted in TLS 1.3)", body, available);
                    break;
            }
            names.Add(info);
            if (available < msgLen) break;
            o = body + msgLen;
        }
        return names;
    }

    private static void DecodeClientHello(DecodeContext ctx, int o, int len, PacketField msg, bool dtls, bool quic)
    {
        var d = ctx.Data;
        int end = Math.Min(o + len, d.Length);
        if (o + 34 > end) return;
        ushort version = U16(d, o);
        msg.Add("Client version", $"{Names.TlsVersion(version)} (0x{version:X4})", o, 2);
        msg.Add("Random", Hex(d, o + 2, 32), o + 2, 32);
        int p = o + 34;
        if (p >= end) return;
        int sidLen = d[p];
        msg.Add("Session ID", sidLen == 0 ? "(empty)" : Hex(d, p + 1, sidLen), p, 1 + sidLen);
        p += 1 + sidLen;
        if (dtls && p < end)
        {
            int cookieLen = d[p];
            msg.Add("Cookie", cookieLen == 0 ? "(empty)" : Hex(d, p + 1, cookieLen), p, 1 + cookieLen);
            p += 1 + cookieLen;
        }
        if (p + 2 > end) return;
        int csLen = U16(d, p);
        var cs = msg.Add("Cipher suites", $"{csLen / 2} offered", p, 2 + csLen);
        var offered = new List<string>();
        for (int i = p + 2; i + 2 <= Math.Min(p + 2 + csLen, end); i += 2)
        {
            ushort id = U16(d, i);
            string n = Names.CipherSuite(id);
            cs.Add($"Cipher suite 0x{id:X4}", Names.IsGrease(id) ? n : $"{n}  →  {Names.CipherAlgorithm(id)}", i, 2);
            if (!Names.IsGrease(id)) offered.Add(Names.CipherAlgorithm(id));
        }
        p += 2 + csLen;
        if (p >= end) return;
        int compLen = d[p];
        msg.Add("Compression methods", $"{compLen} ({(compLen == 1 && Has(d, p + 1, 1) && d[p + 1] == 0 ? "null" : Hex(d, p + 1, compLen))})", p, 1 + compLen);
        p += 1 + compLen;

        ctx.Findings.Family ??= dtls ? "DTLS" : "TLS";
        if (offered.Count > 0 && !ctx.Findings.Negotiated)
            ctx.Findings.Detail = "Client offers: " + string.Join(", ", offered.Distinct().Take(6));

        if (p + 2 <= end)
            DecodeExtensions(ctx, p, end, msg, serverHello: false);
    }

    private static void DecodeServerHello(DecodeContext ctx, int o, int len, PacketField msg, bool dtls, bool quic)
    {
        var d = ctx.Data;
        int end = Math.Min(o + len, d.Length);
        if (o + 34 > end) return;
        ushort version = U16(d, o);
        msg.Add("Server version", $"{Names.TlsVersion(version)} (0x{version:X4})", o, 2);
        bool hrr = Hex(d, o + 2, 32) == "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
        msg.Add("Random", hrr ? "HelloRetryRequest magic value" : Hex(d, o + 2, 32), o + 2, 32);
        int p = o + 34;
        if (p >= end) return;
        int sidLen = d[p];
        msg.Add("Session ID", sidLen == 0 ? "(empty)" : Hex(d, p + 1, sidLen), p, 1 + sidLen);
        p += 1 + sidLen;
        if (p + 3 > end) return;
        ushort suite = U16(d, p);
        string alg = Names.CipherAlgorithm(suite);
        var cs = msg.Add("Selected cipher suite", $"{Names.CipherSuite(suite)} (0x{suite:X4})", p, 2);
        cs.Secure("Bulk encryption", alg);
        if (Names.KeyExchange(suite) is { Length: > 0 } kx) cs.Secure("Key exchange", kx);
        p += 2;
        msg.Add("Compression method", d[p] == 0 ? "null" : d[p].ToString(), p, 1);
        p += 1;

        var f = ctx.Findings;
        f.Family = quic ? "QUIC" : dtls ? "DTLS" : "TLS";
        f.Version ??= Names.TlsVersion(version);
        f.Cipher = $"{Names.CipherSuite(suite)} ({alg})";
        f.Negotiated = !hrr;
        f.Detail = Names.KeyExchange(suite);

        if (p + 2 <= end)
            DecodeExtensions(ctx, p, end, msg, serverHello: true);
        if (hrr) msg.Info("HelloRetryRequest", "the server asks the client for another key share");
    }

    private static void DecodeExtensions(DecodeContext ctx, int p, int end, PacketField msg, bool serverHello)
    {
        var d = ctx.Data;
        int extLen = U16(d, p);
        var exts = msg.Add("Extensions", $"{extLen} bytes", p, 2 + Math.Min(extLen, end - p - 2));
        int e = p + 2;
        int extEnd = Math.Min(e + extLen, end);
        var f = ctx.Findings;
        while (e + 4 <= extEnd)
        {
            ushort type = U16(d, e);
            int l = U16(d, e + 2);
            int b = e + 4;
            int avail = Math.Min(l, extEnd - b);
            var ext = exts.Add($"Extension: {Names.TlsExtension(type)}", $"type {type}, length {l}", e, 4 + avail);
            switch (type)
            {
                case 0 when avail >= 5:
                {
                    int nameLen = U16(d, b + 3);
                    string host = Latin1(d, b + 5, Math.Min(nameLen, avail - 5));
                    ext.Add("Server name", host, b + 5, Math.Min(nameLen, avail - 5));
                    ext.Value = host;
                    f.ServerName = host;
                    break;
                }
                case 16 when avail >= 2:
                {
                    var protos = new List<string>();
                    for (int i = b + 2; i < b + avail;)
                    {
                        int pl = d[i];
                        protos.Add(Latin1(d, i + 1, pl));
                        i += 1 + pl;
                    }
                    ext.Value = string.Join(", ", protos);
                    f.Alpn = serverHello || f.Alpn == null ? ext.Value : f.Alpn;
                    break;
                }
                case 43:
                {
                    if (serverHello && avail >= 2)
                    {
                        ushort v = U16(d, b);
                        ext.Value = Names.TlsVersion(v);
                        f.Version = Names.TlsVersion(v);
                        ext.Secure("Negotiated version", f.Version);
                    }
                    else if (avail >= 1)
                    {
                        var vs = new List<string>();
                        for (int i = b + 1; i + 2 <= b + avail; i += 2)
                            if (!Names.IsGrease(U16(d, i))) vs.Add(Names.TlsVersion(U16(d, i)));
                        ext.Value = string.Join(", ", vs);
                    }
                    break;
                }
                case 10 when avail >= 2:
                {
                    var gs = new List<string>();
                    for (int i = b + 2; i + 2 <= b + avail; i += 2)
                        if (!Names.IsGrease(U16(d, i))) gs.Add(Names.NamedGroup(U16(d, i)));
                    ext.Value = string.Join(", ", gs);
                    break;
                }
                case 13 when avail >= 2:
                {
                    var ss = new List<string>();
                    for (int i = b + 2; i + 2 <= b + avail; i += 2)
                        if (!Names.IsGrease(U16(d, i))) ss.Add(Names.SignatureScheme(U16(d, i)));
                    ext.Value = string.Join(", ", ss);
                    break;
                }
                case 51:
                {
                    if (serverHello && avail >= 2)
                    {
                        string g = Names.NamedGroup(U16(d, b));
                        ext.Value = g;
                        ext.Secure("Key exchange group", g);
                        f.Detail = "Key exchange " + g;
                    }
                    else if (avail >= 2)
                    {
                        var gs = new List<string>();
                        for (int i = b + 2; i + 4 <= b + avail;)
                        {
                            ushort g = U16(d, i);
                            int kl = U16(d, i + 2);
                            if (!Names.IsGrease(g)) gs.Add($"{Names.NamedGroup(g)} ({kl} byte key)");
                            i += 4 + kl;
                        }
                        ext.Value = string.Join(", ", gs);
                    }
                    break;
                }
                case 0xFE0D:
                    ext.Secure("Encrypted Client Hello", "the real server name is encrypted; the visible SNI is a public front name");
                    break;
                case 41:
                    ext.Value = "session resumption (PSK)";
                    break;
            }
            e = b + l;
        }
    }
}
