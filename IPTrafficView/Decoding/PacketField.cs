namespace IPTrafficView.Decoding;

public enum FieldKind
{
    /// <summary>A protocol layer (IPv4, TCP, TLS record, ...).</summary>
    Layer,
    Field,
    /// <summary>Derived information, not a byte field (e.g. "Encrypted with AES-256-GCM").</summary>
    Info,
    /// <summary>Encryption / security related information.</summary>
    Security,
    Warning
}

/// <summary>
/// One node of the decoded packet tree. <see cref="Offset"/>/<see cref="Length"/> are byte positions in the
/// captured packet so the hex view can highlight the field.
/// </summary>
public sealed class PacketField
{
    public PacketField(string name, string value, int offset, int length, FieldKind kind = FieldKind.Field)
    {
        Name = name;
        Value = value;
        Offset = offset;
        Length = length;
        Kind = kind;
    }

    public string Name { get; }
    public string Value { get; set; }
    public int Offset { get; }
    public int Length { get; set; }
    public FieldKind Kind { get; }
    public List<PacketField> Children { get; } = [];

    /// <summary>
    /// The bytes <see cref="Offset"/> refers to when they are not the captured packet itself,
    /// e.g. a decrypted QUIC Initial payload or a reassembled TLS handshake. Null = the packet.
    /// </summary>
    public byte[]? Buffer { get; set; }

    public string Display => string.IsNullOrEmpty(Value) ? Name : $"{Name}: {Value}";

    public PacketField Add(string name, string value, int offset, int length, FieldKind kind = FieldKind.Field)
    {
        var f = new PacketField(name, value, offset, length, kind);
        Children.Add(f);
        return f;
    }

    public PacketField Info(string name, string value = "") => Add(name, value, Offset, 0, FieldKind.Info);
    public PacketField Warn(string text) => Add(text, "", Offset, 0, FieldKind.Warning);
    public PacketField Secure(string name, string value) => Add(name, value, Offset, 0, FieldKind.Security);

    public override string ToString() => Display;
}

/// <summary>One cell of an RFC style header diagram (32 bits per row).</summary>
public sealed record DiagramCell(int BitOffset, int BitLength, string Label, string Value);

/// <summary>A header drawn as the classic RFC 791/793 bit diagram.</summary>
public sealed class HeaderDiagram(string title, int byteOffset)
{
    public string Title { get; } = title;

    /// <summary>Offset of the header's first byte in the packet.</summary>
    public int ByteOffset { get; } = byteOffset;
    public List<DiagramCell> Cells { get; } = [];

    public HeaderDiagram Cell(int bitOffset, int bitLength, string label, string value)
    {
        Cells.Add(new DiagramCell(bitOffset, bitLength, label, value));
        return this;
    }
}

/// <summary>Result of decoding one packet.</summary>
public sealed class DecodedPacket
{
    public List<PacketField> Layers { get; } = [];
    public List<HeaderDiagram> Diagrams { get; } = [];

    public string Source { get; set; } = "";
    public string Destination { get; set; } = "";

    /// <summary>Highest decoded protocol, like Wireshark's "Protocol" column (TCP, TLSv1.3, DNS, ESP, ...).</summary>
    public string Protocol { get; set; } = "";

    /// <summary>Short one-line description ("Info" column).</summary>
    public string Info { get; set; } = "";

    /// <summary>Encryption in use for this packet, when known (e.g. "TLS 1.3 · AES-256-GCM").</summary>
    public string Encryption { get; set; } = "";

    /// <summary>Range of the transport payload (application data) inside the packet.</summary>
    public int PayloadOffset { get; set; }
    public int PayloadLength { get; set; }
}
