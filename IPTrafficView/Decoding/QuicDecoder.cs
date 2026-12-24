using System.IO;
using System.Security.Cryptography;
using System.Text;
using IPTrafficView.Models;
using static IPTrafficView.Decoding.Bytes;

namespace IPTrafficView.Decoding;

/// <summary>
/// QUIC (HTTP/3) dissector. Initial packets are protected with keys derived from the client's
/// Destination Connection ID (RFC 9001 §5.2), so they can be decrypted here to reveal the TLS 1.3
/// ClientHello / ServerHello inside — including the negotiated cipher suite. All later packets
/// (Handshake, 1-RTT) use keys from the TLS handshake and stay encrypted.
/// </summary>
internal static class QuicDecoder
{
    private const uint Version1 = 0x00000001;
    private const uint Version2 = 0x6b3343cf;
    private static readonly byte[] SaltV1 = Convert.FromHexString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
    private static readonly byte[] SaltV2 = Convert.FromHexString("0dede3def700a6db819381be6e269dcbf9bd2ed9");

    public static bool LooksLikeQuicLong(byte[] d, int o, int len)
    {
        if (len < 7 || !Has(d, o, 7) || (d[o] & 0xC0) != 0xC0) return false;
        uint v = U32(d, o + 1);
        return v is Version1 or Version2 or 0 || (v & 0xFF000000) == 0xFF000000 || (v & 0x0F0F0F0F) == 0x0A0A0A0A;
    }

    public static bool LooksLikeQuicShort(byte[] d, int o, int len) =>
        len >= 20 && Has(d, o, 1) && (d[o] & 0xC0) == 0x40;

    public static void Decode(DecodeContext ctx, int o, int len, List<PacketField> layers)
    {
        var d = ctx.Data;
        int end = Math.Min(o + len, d.Length);
        var infos = new List<string>();
        var layer = new PacketField("QUIC (RFC 9000)", "", o, end - o, FieldKind.Layer);
        layers.Add(layer);
        ctx.Findings.Family ??= "QUIC";

        if ((d[o] & 0x80) == 0)
        {
            layer.Add("Header form", "Short header (1-RTT)", o, 1);
            layer.Add("Destination connection ID + protected packet number", "", o + 1, Math.Min(20, end - o - 1));
            layer.Add("Encrypted payload", $"{end - o} bytes – 1-RTT keys come from the TLS 1.3 handshake", o, end - o, FieldKind.Security);
            ctx.Result.Protocol = "QUIC";
            ctx.Result.Info = "Protected payload (1-RTT)";
            layer.Value = "1-RTT protected";
            return;
        }

        // A datagram can hold several coalesced long-header packets.
        while (o + 7 <= end && (d[o] & 0x80) != 0)
        {
            int start = o;
            byte first = d[o];
            uint version = U32(d, o + 1);
            int p = o + 5;
            int dcidLen = d[p];
            byte[] dcid = d.AsSpan(p + 1, Math.Min(dcidLen, Math.Max(0, end - p - 1))).ToArray();
            p += 1 + dcidLen;
            if (p >= end) break;
            int scidLen = d[p];
            p += 1 + scidLen;
            if (p > end) break;

            if (version == 0)
            {
                var vn = layer.Add("Version Negotiation", "", start, end - start);
                for (int i = p; i + 4 <= end; i += 4) vn.Add("Supported version", $"0x{U32(d, i):X8}", i, 4);
                infos.Add("Version Negotiation");
                break;
            }

            int typeBits = (first >> 4) & 3;
            string type = version == Version2
                ? typeBits switch { 1 => "Initial", 2 => "0-RTT", 3 => "Handshake", _ => "Retry" }
                : typeBits switch { 0 => "Initial", 1 => "0-RTT", 2 => "Handshake", _ => "Retry" };

            var pkt = layer.Add($"QUIC {type} packet", $"version {VersionName(version)}", start, end - start);
            pkt.Add("Header form / fixed bit / type", $"Long header, {type} (0x{first:X2}, low bits protected)", start, 1);
            pkt.Add("Version", VersionName(version), start + 1, 4);
            pkt.Add("Destination connection ID", dcidLen == 0 ? "(empty)" : Convert.ToHexString(dcid).ToLowerInvariant(), start + 5, 1 + dcidLen);
            pkt.Add("Source connection ID", scidLen == 0 ? "(empty)" : Hex(d, start + 7 + dcidLen, scidLen), start + 6 + dcidLen, 1 + scidLen);

            if (type == "Retry")
            {
                pkt.Add("Retry token + integrity tag", $"{end - p} bytes", p, end - p);
                infos.Add("Retry");
                break;
            }

            int tokenStart = p;
            if (type == "Initial")
            {
                long tokenLen = ReadVarint(d, ref p);
                pkt.Add("Token", tokenLen == 0 ? "(none)" : $"{tokenLen} bytes", tokenStart, (int)(p - tokenStart + tokenLen));
                p += (int)tokenLen;
            }
            int lenStart = p;
            long payloadLen = ReadVarint(d, ref p);
            pkt.Add("Length", $"{payloadLen} (packet number + payload)", lenStart, p - lenStart);
            int pnOffset = p;
            int pktEnd = (int)Math.Min(end, pnOffset + payloadLen);
            if (payloadLen <= 0 || pnOffset >= end) break;

            infos.Add(type);
            if (type == "Initial")
            {
                // Keys derive from the client's *original* DCID. Try what we know first, then the alternatives
                // (the direction guess can be wrong when the client's first packet was not captured).
                byte[]? stored = ctx.Security?.QuicOriginalDcid(ctx.Packet.Conversation);
                bool guessClient = ctx.Security?.QuicIsFromClient(ctx.Packet) ?? ctx.SourcePort > ctx.DestinationPort;
                byte[]? plain = null;
                int pn = 0;
                bool fromClient = guessClient;
                foreach (var (keyDcid, client) in new[] { (stored, guessClient), (dcid, guessClient), (stored, !guessClient), (dcid, !guessClient) })
                {
                    if (keyDcid == null) continue;
                    plain = TryDecryptInitial(d, start, pnOffset, pktEnd, keyDcid, client, version, out pn);
                    if (plain == null) continue;
                    fromClient = client;
                    if (client && stored == null && ReferenceEquals(keyDcid, dcid)) ctx.Findings.QuicInitialDcid = dcid;
                    break;
                }
                if (plain != null)
                {
                    pkt.Add("Sent by", fromClient ? "client" : "server", start, 0, FieldKind.Info);
                    pkt.Add("Packet number", pn.ToString(), pnOffset, 1);
                    var dec = pkt.Add("Decrypted payload", $"{plain.Length} bytes  (Initial keys from DCID, AES-128-GCM)", pnOffset, pktEnd - pnOffset, FieldKind.Security);
                    DecodeFrames(ctx, plain, dec, fromClient, infos);
                }
                else
                {
                    pkt.Add("Protected payload", $"{pktEnd - pnOffset} bytes (could not derive the Initial keys – the client's first packet was not captured)",
                        pnOffset, pktEnd - pnOffset, FieldKind.Security);
                }
            }
            else
            {
                pkt.Add("Protected payload", $"{pktEnd - pnOffset} bytes – {type} keys come from the TLS handshake", pnOffset, pktEnd - pnOffset, FieldKind.Security);
            }
            o = pktEnd;
        }

        // Anything after the last long header packet in the datagram is a coalesced short-header packet.
        if (o < end && (d[o] & 0x80) == 0 && infos.Count > 0)
        {
            layer.Add("Coalesced 1-RTT packet (protected)", $"{end - o} bytes", o, end - o, FieldKind.Security);
            infos.Add("Protected payload");
        }

        layer.Value = string.Join(", ", infos);
        ctx.Result.Protocol = "QUIC";
        if (ctx.Result.Info is not { Length: > 0 } || !ctx.Result.Info.Contains("Hello")) ctx.Result.Info = string.Join(", ", infos);
    }

    private static string VersionName(uint v) => v switch
    {
        Version1 => "1 (RFC 9000)",
        Version2 => "2 (RFC 9369)",
        0 => "Version negotiation",
        _ when (v & 0xFF000000) == 0xFF000000 => $"draft-{v & 0xFF}",
        _ => $"0x{v:X8}"
    };

    private static long ReadVarint(byte[] d, ref int p)
    {
        if (p >= d.Length) return 0;
        int prefix = d[p] >> 6;
        int len = 1 << prefix;
        if (!Has(d, p, len)) { p = d.Length; return 0; }
        long v = d[p] & 0x3F;
        for (int i = 1; i < len; i++) v = (v << 8) | d[p + i];
        p += len;
        return v;
    }

    // ---- Initial packet protection (RFC 9001 §5) ------------------------------------------------

    internal static byte[]? TryDecryptInitial(byte[] d, int start, int pnOffset, int pktEnd, byte[] dcid, bool fromClient, uint version, out int packetNumber)
    {
        packetNumber = 0;
        try
        {
            if (pnOffset + 4 + 16 > pktEnd || dcid.Length == 0) return null;
            bool v2 = version == Version2;
            byte[] initial = HKDF.Extract(HashAlgorithmName.SHA256, dcid, v2 ? SaltV2 : SaltV1);
            byte[] secret = ExpandLabel(initial, fromClient ? "client in" : "server in", 32);
            byte[] key = ExpandLabel(secret, v2 ? "quicv2 key" : "quic key", 16);
            byte[] iv = ExpandLabel(secret, v2 ? "quicv2 iv" : "quic iv", 12);
            byte[] hp = ExpandLabel(secret, v2 ? "quicv2 hp" : "quic hp", 16);

            // Remove header protection.
            using var aes = Aes.Create();
            aes.Key = hp;
            byte[] mask = aes.EncryptEcb(d.AsSpan(pnOffset + 4, 16), PaddingMode.None);
            var header = d.AsSpan(start, pnOffset - start + 4).ToArray();
            header[0] ^= (byte)(mask[0] & 0x0F);
            int pnLen = (header[0] & 3) + 1;
            int pnPos = pnOffset - start;
            for (int i = 0; i < pnLen; i++) header[pnPos + i] ^= mask[1 + i];
            for (int i = 0; i < pnLen; i++) packetNumber = (packetNumber << 8) | header[pnPos + i];
            var aad = header.AsSpan(0, pnPos + pnLen);

            byte[] nonce = (byte[])iv.Clone();
            for (int i = 0; i < 8; i++) nonce[11 - i] ^= (byte)((long)packetNumber >> (8 * i));

            int ctStart = pnOffset + pnLen;
            int ctLen = pktEnd - ctStart - 16;
            if (ctLen <= 0) return null;
            var plain = new byte[ctLen];
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(nonce, d.AsSpan(ctStart, ctLen), d.AsSpan(ctStart + ctLen, 16), plain, aad);
            return plain;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static byte[] ExpandLabel(byte[] secret, string label, int length)
    {
        var full = Encoding.ASCII.GetBytes("tls13 " + label);
        var info = new byte[2 + 1 + full.Length + 1];
        info[0] = (byte)(length >> 8);
        info[1] = (byte)length;
        info[2] = (byte)full.Length;
        full.CopyTo(info, 3);
        info[^1] = 0;
        return HKDF.Expand(HashAlgorithmName.SHA256, secret, length, info);
    }

    // ---- Frames ---------------------------------------------------------------------------------

    private static void DecodeFrames(DecodeContext ctx, byte[] plain, PacketField parent, bool fromClient, List<string> infos)
    {
        var crypto = new List<(long Offset, int Start, int Length)>();
        int p = 0;
        int paddingStart = -1, padding = 0;
        while (p < plain.Length)
        {
            int frameStart = p;
            long type = ReadVarint(plain, ref p);
            if (type == 0)
            {
                if (paddingStart < 0) paddingStart = frameStart;
                padding++;
                continue;
            }
            if (padding > 0)
            {
                parent.Add("PADDING frames", $"{padding} bytes", paddingStart, padding);
                padding = 0;
                paddingStart = -1;
            }
            switch (type)
            {
                case 0x01:
                    parent.Add("PING frame", "", frameStart, 1);
                    break;
                case 0x02 or 0x03:
                {
                    long largest = ReadVarint(plain, ref p);
                    long delay = ReadVarint(plain, ref p);
                    long count = ReadVarint(plain, ref p);
                    ReadVarint(plain, ref p);
                    for (long i = 0; i < count && p < plain.Length; i++) { ReadVarint(plain, ref p); ReadVarint(plain, ref p); }
                    if (type == 0x03) { ReadVarint(plain, ref p); ReadVarint(plain, ref p); ReadVarint(plain, ref p); }
                    parent.Add("ACK frame", $"largest acknowledged {largest}, delay {delay}", frameStart, p - frameStart);
                    break;
                }
                case 0x06:
                {
                    long off = ReadVarint(plain, ref p);
                    long len = ReadVarint(plain, ref p);
                    int dataStart = p;
                    int avail = (int)Math.Min(len, plain.Length - p);
                    parent.Add("CRYPTO frame", $"offset {off}, length {len}", frameStart, dataStart - frameStart + avail);
                    crypto.Add((off, dataStart, avail));
                    p += avail;
                    break;
                }
                case 0x1C or 0x1D:
                {
                    long code = ReadVarint(plain, ref p);
                    if (type == 0x1C) ReadVarint(plain, ref p);
                    long reasonLen = ReadVarint(plain, ref p);
                    string reason = Latin1(plain, p, (int)Math.Min(reasonLen, plain.Length - p));
                    p += (int)Math.Min(reasonLen, plain.Length - p);
                    parent.Add("CONNECTION_CLOSE frame", $"error 0x{code:X} {reason}", frameStart, p - frameStart);
                    infos.Add("CONNECTION_CLOSE");
                    break;
                }
                default:
                    parent.Add($"Frame type 0x{type:X}", $"{plain.Length - frameStart} bytes (not decoded)", frameStart, plain.Length - frameStart);
                    p = plain.Length;
                    break;
            }
        }
        if (padding > 0) parent.Add("PADDING frames", $"{padding} bytes", paddingStart, padding);
        foreach (var c in parent.Children) c.Buffer = plain;

        if (crypto.Count == 0) return;

        // Reassemble the CRYPTO stream (clients like Chrome shuffle and split the frames).
        var ordered = crypto.OrderBy(c => c.Offset).ToList();
        foreach (var c in ordered)
            ctx.Findings.QuicCrypto.Add((c.Offset, plain.AsSpan(c.Start, c.Length).ToArray(), fromClient));

        long expected = 0;
        using var ms = new MemoryStream();
        foreach (var c in ordered)
        {
            if (c.Offset > expected) break;
            int skip = (int)(expected - c.Offset);
            if (skip >= c.Length) continue;
            ms.Write(plain, c.Start + skip, c.Length - skip);
            expected = c.Offset + c.Length;
        }
        if (ms.Length < 4 || ordered[0].Offset != 0)
        {
            parent.Add("TLS handshake", $"CRYPTO data starts at offset {ordered[0].Offset} – continues a message from an earlier packet", 0, 0, FieldKind.Info);
            return;
        }
        var stream = ms.ToArray();
        DecodeCryptoStream(ctx, stream, parent, infos);
    }

    /// <summary>Decodes reassembled CRYPTO stream bytes as TLS handshake messages.</summary>
    internal static void DecodeCryptoStream(DecodeContext ctx, byte[] stream, PacketField parent, List<string> infos)
    {
        var sub = new DecodeContext(new CapturedPacket(0, ctx.Packet.Timestamp, stream, stream.Length, ctx.Packet.Outbound, ctx.Packet.Conversation),
            new DecodedPacket());
        var tls = new PacketField("TLS 1.3 handshake (from CRYPTO frames)", $"{stream.Length} bytes", 0, stream.Length, FieldKind.Layer);
        var names = TlsDecoder.DecodeHandshakeMessages(sub, 0, stream.Length, tls, dtls: false, quic: true);
        SetBuffer(tls, stream);
        parent.Children.Add(tls);
        infos.InsertRange(0, names);

        var f = ctx.Findings;
        var s = sub.Findings;
        f.Family = "QUIC";
        f.ServerName ??= s.ServerName;
        f.Alpn ??= s.Alpn;
        if (s.Cipher != null)
        {
            f.Cipher = s.Cipher;
            f.Negotiated = s.Negotiated;
        }
        f.Version = "QUIC + TLS 1.3";
        f.Detail ??= s.Detail;
        ctx.Result.Info = string.Join(", ", infos);
    }

    internal static void SetBuffer(PacketField field, byte[] buffer)
    {
        field.Buffer = buffer;
        foreach (var c in field.Children) SetBuffer(c, buffer);
    }
}
