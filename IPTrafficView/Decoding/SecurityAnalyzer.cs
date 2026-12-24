using System.IO;
using System.Collections.Concurrent;
using System.Net;
using IPTrafficView.Models;
using static IPTrafficView.Decoding.Bytes;

namespace IPTrafficView.Decoding;

/// <summary>What is known about the encryption of one conversation.</summary>
public sealed class ConversationSecurity
{
    public string? Family { get; internal set; }
    public string? Version { get; internal set; }
    public string? Cipher { get; internal set; }
    public bool Negotiated { get; internal set; }
    public string? ServerName { get; internal set; }
    public string? Alpn { get; internal set; }
    public string? Detail { get; internal set; }
    public bool Cleartext { get; internal set; }

    /// <summary>Packet number of the handshake message the cipher was learned from.</summary>
    public long HandshakePacket { get; internal set; }

    internal string[]? SshClient, SshServer;

    public bool IsEmpty => Family == null && Cipher == null && !Cleartext;

    public string Summary
    {
        get
        {
            if (Cipher == null && Cleartext)
                return $"⚠ Not encrypted ({Family ?? "cleartext"})";
            var parts = new List<string>();
            string head = Version is { Length: > 0 } v && (Family == null || v.Contains(Family, StringComparison.OrdinalIgnoreCase)) ? v
                        : Family is { Length: > 0 } fam ? (Version is { Length: > 0 } ver ? $"{fam} ({ver})" : fam) : "";
            if (head.Length > 0) parts.Add(head);
            if (Cipher is { Length: > 0 } c) parts.Add(Negotiated ? c : c + " (offered)");
            if (ServerName is { Length: > 0 } sni) parts.Add("SNI " + sni);
            if (Alpn is { Length: > 0 } alpn) parts.Add(alpn);
            return string.Join(" · ", parts);
        }
    }

    internal ConversationSecurity Clone() => (ConversationSecurity)MemberwiseClone();
}

/// <summary>
/// Watches captured packets for encryption handshakes (TLS/DTLS/QUIC hellos, IKE SA proposals, SSH KEXINIT,
/// WireGuard, OpenVPN, SMB3 negotiate, ...) and remembers per conversation which encryption is used.
/// Only packets that can contain a handshake are fully decoded, so bulk traffic stays cheap.
/// </summary>
public sealed class SecurityAnalyzer
{
    private const int MaxConversations = 200_000;
    private const int MaxReassembly = 64 * 1024;

    private readonly ConcurrentDictionary<ConversationKey, ConversationSecurity> _map = new();
    private readonly ConcurrentDictionary<IPAddress, ConversationSecurity> _vpnPeers = new();
    private readonly ConcurrentDictionary<ConversationKey, (byte[] Dcid, bool ClientOutbound)> _quic = new();
    private readonly ConcurrentDictionary<(ConversationKey, bool), CryptoAssembler> _quicCrypto = new();
    private readonly ConcurrentDictionary<(ConversationKey, bool), TcpAssembler> _tls = new();

    public int Count => _map.Count;

    public ConversationSecurity? Get(ConversationKey key)
    {
        _map.TryGetValue(key, out var s);
        bool ipsec = key.Protocol == "ESP" || (key.Protocol == "UDP" && (key.RemotePort == 4500 || key.LocalPort == 4500));
        if (ipsec && _vpnPeers.TryGetValue(key.RemoteAddress, out var peer) && (s == null || s.Cipher == null))
        {
            var merged = peer.Clone();
            merged.Family = key.Protocol == "ESP" ? "IPsec ESP" : "IPsec (NAT-T)";
            merged.Version = peer.Family;
            merged.Detail = "IKE SA cipher; the ESP child SA is negotiated encrypted (usually the same algorithm)";
            return merged;
        }
        return s;
    }

    public ConversationSecurity? GetVpnPeer(IPAddress remote) => _vpnPeers.TryGetValue(remote, out var s) ? s : null;

    public byte[]? QuicOriginalDcid(ConversationKey key) => _quic.TryGetValue(key, out var q) ? q.Dcid : null;

    public bool QuicIsFromClient(CapturedPacket p) =>
        _quic.TryGetValue(p.Conversation, out var q)
            ? p.Outbound == q.ClientOutbound
            : p.Outbound == p.Conversation.LocalPort > p.Conversation.RemotePort;

    public void Clear()
    {
        _map.Clear();
        _vpnPeers.Clear();
        _quic.Clear();
        _quicCrypto.Clear();
        _tls.Clear();
    }

    // ---- Capture-time inspection -------------------------------------------------------------------

    public void Inspect(CapturedPacket p)
    {
        var d = p.Data;
        if (d.Length < 20 || d[0] >> 4 != 4) return;
        int ihl = (d[0] & 0xF) * 4;
        int total = U16(d, 2);
        int end = total > 0 && total <= d.Length ? total : d.Length;
        byte proto = d[9];
        if ((U16(d, 6) & 0x1FFF) != 0) return; // non-first fragment
        var key = p.Conversation;
        _map.TryGetValue(key, out var state);

        switch (proto)
        {
            case 6 when end >= ihl + 20:
            {
                int th = (d[ihl + 12] >> 4) * 4;
                int o = ihl + th, len = end - o;
                if (len <= 0) return;
                int sport = U16(d, ihl), dport = U16(d, ihl + 2);
                uint seq = U32(d, ihl + 4);

                if (_tls.TryGetValue((key, p.Outbound), out var asm))
                {
                    if (asm.Append(seq, d, o, len) is byte[] whole)
                    {
                        _tls.TryRemove((key, p.Outbound), out _);
                        DecodeReassembled(p, ihl + th, whole);
                    }
                    else if (asm.Failed) _tls.TryRemove((key, p.Outbound), out _);
                    return;
                }

                if (d[o] == 22 && TlsDecoder.LooksLikeTls(d, o, len))
                {
                    if (state is { Negotiated: true } && state.ServerName != null) return;
                    // Decode what this segment has (e.g. the ServerHello at the start of a large record) and, when the
                    // record continues in later segments (big post-quantum ClientHellos), collect those too.
                    Full(p);
                    int needed = TlsRecordsLength(d, o, len);
                    if (needed > len && needed < MaxReassembly)
                    {
                        var a = new TcpAssembler(seq, needed);
                        a.Append(seq, d, o, len);
                        _tls[(key, p.Outbound)] = a;
                    }
                    return;
                }
                bool ssh = sport == 22 || dport == 22 || StartsWith(d, o, len, "SSH-");
                if (ssh && (state?.Negotiated != true)) { Full(p); return; }
                if ((sport == 445 || dport == 445) && len > 20 && d[o + 4] is 0xFE && U16LE(d, o + 16) == 0) { Full(p); return; }
                if ((sport == 1194 || dport == 1194) && state?.Negotiated != true) { Full(p); return; }
                if (state == null && (len > 4 && (StartsWith(d, o, len, "GET ") || StartsWith(d, o, len, "POST ") ||
                                                   StartsWith(d, o, len, "HTTP/1.") || StartsWith(d, o, len, "PUT ") || StartsWith(d, o, len, "HEAD "))))
                    Full(p);
                return;
            }
            case 17 when end >= ihl + 8:
            {
                int o = ihl + 8, len = end - o;
                if (len <= 0) return;
                int sport = U16(d, ihl), dport = U16(d, ihl + 2);
                bool Port(int x) => sport == x || dport == x;

                if (Port(500) || (Port(4500) && len >= 4 && U32(d, o) == 0)) { Full(p); return; }
                if (state != null && state.Negotiated && !Port(443)) return;
                if (Port(53) || Port(5353) || Port(5355)) { if (state == null) Full(p); return; }
                if (Port(1194) || Port(1701)) { Full(p); return; }
                if (VpnDecoders.LooksLikeWireGuard(d, o, len) && state == null) { Full(p); return; }
                if (TlsDecoder.LooksLikeDtls(d, o, len) && d[o] == 22) { Full(p); return; }
                if (QuicDecoder.LooksLikeQuicLong(d, o, len) && !(state is { Negotiated: true } && state.ServerName != null)) { Full(p); return; }
                return;
            }
            case 47 when state == null:
                Full(p);
                return;
        }
    }

    /// <summary>Total length of the TLS records at the start of a segment (first record only for big ones).</summary>
    private static int TlsRecordsLength(byte[] d, int o, int len) => 5 + U16(d, o + 3);

    private void DecodeReassembled(CapturedPacket first, int headerLength, byte[] payload)
    {
        var data = new byte[headerLength + payload.Length];
        Array.Copy(first.Data, data, headerLength);
        payload.CopyTo(data, headerLength);
        int total = Math.Min(data.Length, 65535);
        data[2] = (byte)(total >> 8);
        data[3] = (byte)total;
        var synthetic = new CapturedPacket(first.Number, first.Timestamp, data, data.Length, first.Outbound, first.Conversation);
        Full(synthetic);
    }

    private void Full(CapturedPacket p)
    {
        var ctx = PacketDecoder.DecodeWithFindings(p, this);
        Merge(p, ctx.Findings);
    }

    // ---- Merging ----------------------------------------------------------------------------------

    internal void Merge(CapturedPacket p, SecurityFindings f)
    {
        var key = p.Conversation;

        if (f.QuicInitialDcid is { } dcid)
            _quic.TryAdd(key, (dcid, p.Outbound));
        if (f.QuicCrypto.Count > 0)
            MergeQuicCrypto(p, f);

        if (f.IsEmpty) return;
        if (_map.Count > MaxConversations) _map.Clear();
        var s = _map.GetOrAdd(key, static _ => new ConversationSecurity());

        lock (s)
        {
            if (f.Family != null && (s.Family == null || s.Family is "Cleartext" or "TLS" && f.Family is "OpenVPN" or "QUIC"))
                s.Family = f.Family;
            if (f.Version != null && (f.Negotiated || s.Version == null || f.Family == "SSH" || f.Version.StartsWith("TLS 1.3")))
                s.Version = f.Version;
            if (f.Cipher != null && (f.Negotiated || !s.Negotiated))
            {
                s.Cipher = f.Cipher;
                if (f.Negotiated)
                {
                    s.Negotiated = true;
                    s.HandshakePacket = p.Number;
                }
            }
            if (f.ServerName != null) s.ServerName ??= f.ServerName;
            if (f.Alpn != null && (f.Negotiated || s.Alpn == null)) s.Alpn = f.Alpn;
            if (f.Detail != null && (f.Negotiated || s.Detail == null)) s.Detail = f.Detail;
            if (f.Cleartext && s.Cipher == null) s.Cleartext = true;

            if (f.SshKexInit != null)
            {
                if (f.SshFromClient == true) s.SshClient = f.SshKexInit; else s.SshServer = f.SshKexInit;
                if (s.SshClient != null && s.SshServer != null) NegotiateSsh(s, p.Number);
                else if (!s.Negotiated) s.Cipher = "offered: " + FirstItems((s.SshClient ?? s.SshServer)![2], 3);
            }
        }

        if (f.Family is "IKEv2" or "IKEv1" && f.Cipher != null)
        {
            var peer = _vpnPeers.GetOrAdd(key.RemoteAddress, static _ => new ConversationSecurity());
            lock (peer)
            {
                peer.Family = f.Family;
                if (f.Negotiated || !peer.Negotiated)
                {
                    peer.Cipher = f.Cipher;
                    peer.Negotiated = f.Negotiated;
                    peer.HandshakePacket = p.Number;
                }
            }
        }
    }

    private static string FirstItems(string list, int n) => string.Join(", ", list.Split(',').Take(n)) + (list.Count(c => c == ',') >= n ? ", …" : "");

    private static void NegotiateSsh(ConversationSecurity s, long packet)
    {
        static string Pick(string client, string server)
        {
            var srv = server.Split(',').ToHashSet();
            return client.Split(',').FirstOrDefault(srv.Contains) ?? "(no common algorithm)";
        }
        string kex = Pick(s.SshClient![0], s.SshServer![0]);
        string hostKey = Pick(s.SshClient[1], s.SshServer[1]);
        string enc = Pick(s.SshClient[2], s.SshServer[2]);
        string mac = Pick(s.SshClient[4], s.SshServer[4]);
        bool aead = enc.Contains("gcm") || enc.Contains("chacha20-poly1305");
        s.Cipher = enc + (aead ? "" : " + " + mac);
        s.Detail = $"key exchange {kex}, host key {hostKey}";
        s.Negotiated = true;
        s.HandshakePacket = packet;
    }

    private void MergeQuicCrypto(CapturedPacket p, SecurityFindings f)
    {
        foreach (var group in f.QuicCrypto.GroupBy(c => c.FromClient))
        {
            var asm = _quicCrypto.GetOrAdd((p.Conversation, group.Key), static _ => new CryptoAssembler());
            byte[]? complete;
            lock (asm)
            {
                if (asm.Done) continue;
                foreach (var c in group) asm.Add(c.Offset, c.Data);
                complete = asm.TryComplete();
            }
            if (complete == null) continue;

            // The whole ClientHello/ServerHello is now available: decode it as a stand-alone handshake.
            var ctx = new DecodeContext(new CapturedPacket(p.Number, p.Timestamp, complete, complete.Length, p.Outbound, p.Conversation),
                new DecodedPacket());
            QuicDecoder.DecodeCryptoStream(ctx, complete, new PacketField("", "", 0, 0), []);
            ctx.Findings.QuicCrypto.Clear();
            Merge(p, ctx.Findings);
        }
    }

    public static string Describe(SecurityFindings f)
    {
        if (f.Cipher == null && f.Cleartext) return $"⚠ Not encrypted ({f.Family ?? "cleartext"})";
        var parts = new List<string>();
        if ((f.Version ?? f.Family) is { } v) parts.Add(v);
        if (f.Cipher != null) parts.Add(f.Negotiated ? f.Cipher : f.Cipher + " (offered)");
        if (f.ServerName != null) parts.Add("SNI " + f.ServerName);
        if (f.Detail != null) parts.Add(f.Detail);
        return string.Join(" · ", parts);
    }

    // ---- Reassembly helpers -----------------------------------------------------------------------

    /// <summary>Collects consecutive TCP segments until a TLS handshake record is complete.</summary>
    private sealed class TcpAssembler(uint startSeq, int needed)
    {
        private readonly MemoryStream _data = new();
        private uint _next = startSeq;
        private int _segments;

        public bool Failed { get; private set; }

        public byte[]? Append(uint seq, byte[] d, int o, int len)
        {
            if (seq != _next)
            {
                // Retransmission of data we already have is harmless; a gap means we lost a segment.
                if ((int)(seq - _next) > 0) Failed = true;
                return null;
            }
            _data.Write(d, o, len);
            _next = seq + (uint)len;
            if (++_segments > 48) Failed = true;
            return _data.Length >= needed ? _data.ToArray() : null;
        }
    }

    /// <summary>Re-orders QUIC CRYPTO frames by stream offset.</summary>
    private sealed class CryptoAssembler
    {
        private readonly SortedDictionary<long, byte[]> _parts = [];
        public bool Done { get; private set; }

        public void Add(long offset, byte[] data)
        {
            if (offset < MaxReassembly && !_parts.ContainsKey(offset)) _parts[offset] = data;
        }

        public byte[]? TryComplete()
        {
            using var ms = new MemoryStream();
            long expected = 0;
            foreach (var (off, data) in _parts)
            {
                if (off > expected) break;
                int skip = (int)(expected - off);
                if (skip < data.Length) ms.Write(data, skip, data.Length - skip);
                expected = Math.Max(expected, off + data.Length);
            }
            if (ms.Length < 4) return null;
            var buf = ms.GetBuffer();
            int msgLen = (buf[1] << 16) | (buf[2] << 8) | buf[3];
            if (ms.Length < msgLen + 4) return null;
            Done = true;
            return ms.ToArray();
        }
    }
}
