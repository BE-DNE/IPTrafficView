using IPTrafficView.Models;

namespace IPTrafficView.Decoding;

/// <summary>Encryption facts found while decoding one packet (merged per conversation by <see cref="SecurityAnalyzer"/>).</summary>
public sealed class SecurityFindings
{
    /// <summary>TLS, DTLS, QUIC, IKEv2, IKEv1, IPsec ESP, WireGuard, OpenVPN, SSH, SMB3, PPTP, Cleartext ...</summary>
    public string? Family;

    /// <summary>Protocol version, e.g. "TLS 1.3" or "SSH-2.0-OpenSSH_9.6".</summary>
    public string? Version;

    /// <summary>Negotiated / used encryption, e.g. "TLS_AES_256_GCM_SHA384 (AES-256-GCM)".</summary>
    public string? Cipher;

    /// <summary>True when <see cref="Cipher"/> is the server's final choice (not just an offer).</summary>
    public bool Negotiated;

    public string? ServerName;
    public string? Alpn;
    public string? Detail;
    public bool Cleartext;

    /// <summary>SSH: the 10 KEXINIT name-lists and whether the sender is the client.</summary>
    public string[]? SshKexInit;
    public bool? SshFromClient;

    /// <summary>QUIC: the client's original Destination Connection ID (keys for all Initial packets derive from it).</summary>
    public byte[]? QuicInitialDcid;

    /// <summary>QUIC: decrypted CRYPTO frame data (stream offset, bytes, sent by client).</summary>
    public List<(long Offset, byte[] Data, bool FromClient)> QuicCrypto { get; } = [];

    public bool IsEmpty => Family == null && Cipher == null && ServerName == null && !Cleartext && SshKexInit == null;
}

/// <summary>State shared by the decoders while decoding one packet.</summary>
public sealed class DecodeContext(CapturedPacket packet, DecodedPacket result, SecurityAnalyzer? security = null)
{
    /// <summary>Per-conversation state (QUIC connection IDs, negotiated ciphers); null when decoding stand-alone.</summary>
    public SecurityAnalyzer? Security { get; } = security;

    public CapturedPacket Packet { get; } = packet;
    public byte[] Data { get; } = packet.Data;
    public DecodedPacket Result { get; } = result;
    public SecurityFindings Findings { get; } = new();

    public int SourcePort { get; set; }
    public int DestinationPort { get; set; }

    /// <summary>TCP sequence number of the payload (for TLS reassembly).</summary>
    public uint TcpSequence { get; set; }

    public bool IsPort(int port) => SourcePort == port || DestinationPort == port;

    /// <summary>The higher numbered "client" side is usually the ephemeral port; true when the sender is the client.</summary>
    public bool FromClient(int serverPort) => DestinationPort == serverPort;

    /// <summary>Appends text to the Info column.</summary>
    public void AddInfo(string text)
    {
        if (string.IsNullOrEmpty(text)) return;
        Result.Info = string.IsNullOrEmpty(Result.Info) ? text : Result.Info + ", " + text;
    }

    public void SetProtocol(string protocol, string info)
    {
        Result.Protocol = protocol;
        Result.Info = info;
    }
}
