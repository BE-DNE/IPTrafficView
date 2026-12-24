using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Input;
using IPTrafficView.Decoding;
using IPTrafficView.Helpers;
using IPTrafficView.Models;
using IPTrafficView.Services;

namespace IPTrafficView.ViewModels;

/// <summary>
/// The packet inspector: lists the captured packets of the selected tree node and shows the selected
/// packet as a decoded field tree, RFC header diagrams, a classic hex dump and text translations.
/// </summary>
public sealed class PacketInspectorViewModel : ObservableObject
{
    public static readonly string[] ByteModes = ["Hex", "Binary", "Octal", "Decimal"];
    public static readonly string[] CharModes = ["ASCII", "EBCDIC (IBM 037)", "Latin-1 (ISO 8859-1)", "None"];
    public static readonly string[] TextModes =
    [
        "Payload as text (UTF-8)",
        "Payload as text (Latin-1)",
        "Payload as Base64",
        "Packet as hex dump (xxd)",
        "Packet as hex stream",
        "Packet as C array",
        "Headers as RFC ASCII diagram",
        "Decoded fields (text)"
    ];

    private const int MaxRows = 20_000;

    private readonly PacketStore _store;
    private ConversationScope? _scope;
    private long _nextNumber;
    private PacketRow? _selectedPacket;
    private FieldNode? _selectedField;
    private DecodedPacket? _decoded;
    private string _scopeText = "all conversations";
    private string _statusText = "";
    private string _quickFilter = "";
    private bool _onlyWithPayload;
    private string _byteMode;
    private string _charMode;
    private string _textMode = TextModes[0];
    private string _textView = "";
    private IReadOnlyList<HeaderDiagram> _diagrams = [];
    private List<HexLine> _hexLines = [];
    private byte[] _hexBuffer = [];
    private string _hexTitle = "";
    private int _highlightOffset = -1, _highlightLength;
    private string _encryptionText = "";

    public PacketInspectorViewModel(PacketStore store, AppSettings settings)
    {
        _store = store;
        Settings = settings;
        _byteMode = ByteModes.Contains(settings.HexByteMode) ? settings.HexByteMode : ByteModes[0];
        _charMode = CharModes.Contains(settings.HexCharMode) ? settings.HexCharMode : CharModes[0];

        SavePcapCommand = new RelayCommand(SavePcap, () => Packets.Count > 0);
        CopyTextCommand = new RelayCommand(() => CopyToClipboard(TextView));
        CopyHexCommand = new RelayCommand(() => CopyToClipboard(string.Join(Environment.NewLine, _hexLines.Select(l => l.ToString()))));
        CopyDiagramCommand = new RelayCommand(() => CopyToClipboard(string.Join(Environment.NewLine, _diagrams.Select(DiagramText.Render))));
        ClearSelectionCommand = new RelayCommand(() => SelectedField = null);
    }

    public AppSettings Settings { get; }

    /// <summary>Set by the view: asks for a .pcap file name.</summary>
    public Func<string, string?>? AskPcapPath { get; set; }
    public Action<string>? ShowError { get; set; }

    public RangeObservableCollection<PacketRow> Packets { get; } = [];
    public ObservableCollection<FieldNode> Fields { get; } = [];

    public string[] ByteModeOptions => ByteModes;
    public string[] CharModeOptions => CharModes;
    public string[] TextModeOptions => TextModes;

    public ICommand SavePcapCommand { get; }
    public ICommand CopyTextCommand { get; }
    public ICommand CopyHexCommand { get; }
    public ICommand CopyDiagramCommand { get; }
    public ICommand ClearSelectionCommand { get; }

    public string ScopeText { get => _scopeText; private set => Set(ref _scopeText, value); }
    public string StatusText { get => _statusText; private set => Set(ref _statusText, value); }
    public string EncryptionText { get => _encryptionText; private set => Set(ref _encryptionText, value); }

    public string QuickFilter { get => _quickFilter; set { if (Set(ref _quickFilter, value)) Reload(); } }
    public bool OnlyWithPayload { get => _onlyWithPayload; set { if (Set(ref _onlyWithPayload, value)) Reload(); } }

    public string ByteMode
    {
        get => _byteMode;
        set { if (Set(ref _byteMode, value ?? ByteModes[0])) { Settings.HexByteMode = _byteMode; BuildHex(); } }
    }

    public string CharMode
    {
        get => _charMode;
        set { if (Set(ref _charMode, value ?? CharModes[0])) { Settings.HexCharMode = _charMode; BuildHex(); } }
    }

    public string TextMode { get => _textMode; set { if (Set(ref _textMode, value ?? TextModes[0])) BuildText(); } }
    public string TextView { get => _textView; private set => Set(ref _textView, value); }

    public IReadOnlyList<HeaderDiagram> Diagrams { get => _diagrams; private set => Set(ref _diagrams, value); }
    public List<HexLine> HexLines { get => _hexLines; private set => Set(ref _hexLines, value); }
    public string HexTitle { get => _hexTitle; private set => Set(ref _hexTitle, value); }

    /// <summary>Selected byte range in the captured packet (for the diagram); -1 when the selection is in another buffer.</summary>
    public int HighlightOffset { get => _highlightOffset; private set => Set(ref _highlightOffset, value); }
    public int HighlightLength { get => _highlightLength; private set => Set(ref _highlightLength, value); }

    public PacketRow? SelectedPacket
    {
        get => _selectedPacket;
        set
        {
            if (!Set(ref _selectedPacket, value)) return;
            ShowPacket();
        }
    }

    public FieldNode? SelectedField
    {
        get => _selectedField;
        set
        {
            if (!Set(ref _selectedField, value)) return;
            if (value != null) value.IsSelected = true;
            ApplyFieldSelection();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Scope (which conversations) and live updates
    // ---------------------------------------------------------------------------------------

    /// <summary>Called when the tree selection changes. Null keys = all packets.</summary>
    public void SetScope(IEnumerable<ConversationKey>? keys, string description)
    {
        var set = keys?.ToHashSet();
        bool same = (set == null && _scope == null) || (set != null && _scope != null && _scope.SetEquals(set));
        _scope = set == null ? null : new ConversationScope(set);
        ScopeText = description;
        if (!same) Reload();
    }

    /// <summary>
    /// The selected node gained conversations (new connections of a process): add them to the scope and
    /// insert their already captured packets, without resetting the list (keeps scroll position).
    /// </summary>
    public void ExtendScope(IEnumerable<ConversationKey> keys, string description)
    {
        ScopeText = description;
        if (_scope == null) return;
        var added = keys.Where(_scope.Add).ToHashSet();
        if (added.Count == 0) return;
        var missed = _store.Query(new ConversationScope(added).Contains).Where(p => p.Number < _nextNumber)
            .Select(p => new PacketRow(p, _store.Security)).Where(Matches).ToList();
        foreach (var row in missed)
        {
            int lo = 0, hi = Packets.Count;
            while (lo < hi)
            {
                int mid = (lo + hi) / 2;
                if (Packets[mid].Number < row.Number) lo = mid + 1; else hi = mid;
            }
            Packets.Insert(lo, row);
        }
        TrimRows();
    }

    private bool InScope(ConversationKey key) => _scope == null || _scope.Contains(key);

    public void Reload()
    {
        var selected = _selectedPacket?.Packet.Number;
        long next = _store.NextNumber;
        var rows = _store.Query(InScope).Select(p => new PacketRow(p, _store.Security)).Where(Matches).TakeLast(MaxRows);
        Packets.ReplaceAll(rows);
        _nextNumber = next;
        UpdateStatus();
        var reselect = selected is long n ? Packets.FirstOrDefault(p => p.Number == n) : null;
        if (!ReferenceEquals(reselect, _selectedPacket)) SelectedPacket = reselect;
    }

    /// <summary>Appends newly captured packets (called once per second by the main window refresh).</summary>
    public void Append()
    {
        long next = _store.NextNumber;
        if (next > _nextNumber)
        {
            var newPackets = _store.Query(InScope, _nextNumber);
            _nextNumber = next;
            var rows = newPackets.Select(p => new PacketRow(p, _store.Security)).Where(Matches).TakeLast(MaxRows).ToList();
            if (rows.Count > 2000 || Packets.Count + rows.Count > MaxRows + 2000)
                Packets.ReplaceAll(Packets.Concat(rows).TakeLast(MaxRows).ToList());
            else
                foreach (var row in rows) Packets.Add(row);
            TrimRows();
        }
        else if (next < _nextNumber)
        {
            // The store was cleared.
            Packets.Clear();
            _nextNumber = 0;
            SelectedPacket = null;
        }
        UpdateStatus();
    }

    private void TrimRows()
    {
        int excess = Packets.Count - MaxRows;
        for (int i = 0; i < excess; i++) Packets.RemoveAt(0);
    }

    private void UpdateStatus()
    {

        StatusText = $"{Packets.Count:N0} packets shown · buffer {_store.Count:N0} packets / {ByteFormat.Format(_store.Bytes)}" +
                     (_store.Dropped > 0 ? $" · {_store.Dropped:N0} oldest dropped" : "") +
                     $" · {_store.Security.Count:N0} encrypted/cleartext sessions identified";
        CommandManager.InvalidateRequerySuggested();
    }

    private bool Matches(PacketRow row)
    {
        if (_onlyWithPayload && row.PayloadLength == 0) return false;
        var f = _quickFilter.Trim();
        if (f.Length == 0) return true;
        return row.Protocol.Contains(f, StringComparison.OrdinalIgnoreCase) ||
               row.Info.Contains(f, StringComparison.OrdinalIgnoreCase) ||
               row.Source.Contains(f, StringComparison.OrdinalIgnoreCase) ||
               row.Destination.Contains(f, StringComparison.OrdinalIgnoreCase) ||
               row.Encryption.Contains(f, StringComparison.OrdinalIgnoreCase);
    }

    public void Clear()
    {
        Packets.Clear();
        _nextNumber = 0;
        SelectedPacket = null;
    }

    // ---------------------------------------------------------------------------------------
    // Packet details
    // ---------------------------------------------------------------------------------------

    private void ShowPacket()
    {
        Fields.Clear();
        _selectedField = null;
        OnPropertyChanged(nameof(SelectedField));
        if (_selectedPacket == null)
        {
            _decoded = null;
            Diagrams = [];
            _hexBuffer = [];
            HexTitle = "";
            EncryptionText = "";
            HighlightOffset = -1;
            HighlightLength = 0;
            BuildHex();
            BuildText();
            return;
        }

        // Decode again (not the cached row decode) so encryption learned since is shown.
        _decoded = PacketDecoder.Decode(_selectedPacket.Packet, _store.Security);
        foreach (var layer in _decoded.Layers)
            Fields.Add(new FieldNode(layer, null) { IsExpanded = layer.Kind == FieldKind.Layer && layer.Name.StartsWith("Security") });
        Diagrams = _decoded.Diagrams;
        EncryptionText = _decoded.Encryption;
        _hexBuffer = _selectedPacket.Packet.Data;
        HexTitle = $"Packet #{_selectedPacket.Number} – {_hexBuffer.Length:N0} bytes";
        HighlightOffset = -1;
        HighlightLength = 0;
        BuildHex();
        BuildText();
    }

    private void ApplyFieldSelection()
    {
        var packet = _selectedPacket?.Packet;
        if (packet == null) return;
        var field = _selectedField?.Field;
        var buffer = field?.Buffer ?? packet.Data;
        if (!ReferenceEquals(buffer, _hexBuffer))
        {
            _hexBuffer = buffer;
            HexTitle = field?.Buffer != null
                ? $"Decrypted / reassembled data – {buffer.Length:N0} bytes (not the raw packet)"
                : $"Packet #{packet.Number} – {buffer.Length:N0} bytes";
            BuildHex();
        }
        int offset = field?.Offset ?? -1, length = field?.Length ?? 0;
        HighlightHex(offset, length);
        bool inPacket = field != null && field.Buffer == null;
        HighlightOffset = inPacket ? offset : -1;
        HighlightLength = inPacket ? length : 0;
    }

    /// <summary>Called by the diagram view: select the decoded field that matches the clicked bytes.</summary>
    public void SelectBytes(int offset, int length)
    {
        var best = FindField(Fields, offset, length);
        if (best != null)
        {
            ExpandTo(best);
            SelectedField = best;
        }
        else
        {
            HighlightHex(offset, length);
            HighlightOffset = offset;
            HighlightLength = length;
        }
    }

    private static FieldNode? FindField(IEnumerable<FieldNode> nodes, int offset, int length)
    {
        FieldNode? best = null;
        foreach (var n in nodes)
        {
            var f = n.Field;
            if (f.Buffer != null || f.Length <= 0) continue;
            if (f.Offset <= offset && offset + length <= f.Offset + f.Length)
            {
                if (best == null || f.Length <= best.Field.Length) best = n;
                var inner = FindField(n.Children, offset, length);
                if (inner != null && inner.Field.Length <= best.Field.Length) best = inner;
            }
        }
        return best;
    }

    private static void ExpandTo(FieldNode node)
    {
        for (var p = node.Parent; p != null; p = p.Parent) p.IsExpanded = true;
    }

    // ---------------------------------------------------------------------------------------
    // Hex view
    // ---------------------------------------------------------------------------------------

    private void BuildHex()
    {
        var data = _hexBuffer;
        int perLine = _byteMode == "Binary" ? 8 : 16;
        var charTable = CharTable(_charMode);
        var lines = new List<HexLine>((data.Length + perLine - 1) / perLine);
        for (int o = 0; o < data.Length; o += perLine)
            lines.Add(new HexLine(data, o, Math.Min(perLine, data.Length - o), _byteMode, charTable));
        HexLines = lines;
        if (_selectedField?.Field is { } f && ReferenceEquals(f.Buffer ?? _selectedPacket?.Packet.Data, data))
            HighlightHex(f.Offset, f.Length);
    }

    private int _hlStart = -1, _hlEnd = -1;

    private void HighlightHex(int offset, int length)
    {
        int oldStart = _hlStart, oldEnd = _hlEnd;
        _hlStart = length > 0 ? offset : -1;
        _hlEnd = length > 0 ? offset + length : -1;
        foreach (var line in _hexLines)
        {
            bool touchedOld = oldStart >= 0 && line.Offset < oldEnd && oldStart < line.Offset + line.Count;
            bool touchedNew = _hlStart >= 0 && line.Offset < _hlEnd && _hlStart < line.Offset + line.Count;
            if (touchedOld || touchedNew) line.SetHighlight(_hlStart, _hlEnd);
        }
        FirstHighlightedLine = _hlStart >= 0 ? _hexLines.FirstOrDefault(l => l.Offset + l.Count > _hlStart) : null;
    }

    private HexLine? _firstHighlightedLine;

    /// <summary>The view scrolls this line into view.</summary>
    public HexLine? FirstHighlightedLine { get => _firstHighlightedLine; private set => Set(ref _firstHighlightedLine, value); }

    private static char[]? _ebcdic;

    private static char[]? CharTable(string mode)
    {
        if (mode.StartsWith("None")) return null;
        var table = new char[256];
        if (mode.StartsWith("EBCDIC"))
        {
            if (_ebcdic == null)
            {
                Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
                var enc = Encoding.GetEncoding(37);
                var bytes = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
                var chars = enc.GetChars(bytes);
                _ebcdic = chars.Select(c => char.IsControl(c) || c == '\u00A0' ? '.' : c).ToArray();
            }
            return _ebcdic;
        }
        bool latin1 = mode.StartsWith("Latin");
        for (int i = 0; i < 256; i++)
            table[i] = i is >= 0x20 and < 0x7F || (latin1 && i >= 0xA1) ? (char)i : '.';
        return table;
    }

    // ---------------------------------------------------------------------------------------
    // Text translations
    // ---------------------------------------------------------------------------------------

    private void BuildText()
    {
        var packet = _selectedPacket?.Packet;
        if (packet == null || _decoded == null)
        {
            TextView = "";
            return;
        }
        var d = packet.Data;
        int po = Math.Clamp(_decoded.PayloadOffset, 0, d.Length);
        int pl = Math.Clamp(_decoded.PayloadLength, 0, d.Length - po);
        string text;
        switch (Array.IndexOf(TextModes, _textMode))
        {
            case 0: text = pl == 0 ? "(no payload)" : Printable(Encoding.UTF8.GetString(d, po, pl)); break;
            case 1: text = pl == 0 ? "(no payload)" : Printable(Encoding.Latin1.GetString(d, po, pl)); break;
            case 2: text = pl == 0 ? "(no payload)" : WrapLines(Convert.ToBase64String(d, po, pl), 76); break;
            case 3: text = Xxd(d); break;
            case 4: text = WrapLines(Convert.ToHexString(d).ToLowerInvariant(), 64); break;
            case 5: text = CArray(d, packet.Number); break;
            case 6: text = _decoded.Diagrams.Count == 0 ? "(no header diagrams)" : string.Join(Environment.NewLine, _decoded.Diagrams.Select(DiagramText.Render)); break;
            default: text = FieldsText(_decoded.Layers); break;
        }
        TextView = text.Replace("\n", Environment.NewLine).Replace("\r\r", "\r");
    }

    private static string Printable(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
            sb.Append(c is '\r' or '\n' or '\t' || !char.IsControl(c) ? c : '·');
        return sb.ToString();
    }

    private static string WrapLines(string s, int width)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < s.Length; i += width) sb.Append(s, i, Math.Min(width, s.Length - i)).Append('\n');
        return sb.ToString();
    }

    private static string Xxd(byte[] d)
    {
        var sb = new StringBuilder();
        for (int o = 0; o < d.Length; o += 16)
        {
            sb.Append($"{o:x8}: ");
            for (int i = 0; i < 16; i++)
            {
                sb.Append(o + i < d.Length ? d[o + i].ToString("x2") : "  ");
                if (i % 2 == 1) sb.Append(' ');
            }
            sb.Append(' ');
            for (int i = 0; i < 16 && o + i < d.Length; i++) sb.Append(d[o + i] is >= 0x20 and < 0x7F ? (char)d[o + i] : '.');
            sb.Append('\n');
        }
        return sb.ToString();
    }

    private static string CArray(byte[] d, long number)
    {
        var sb = new StringBuilder($"/* Packet #{number}, {d.Length} bytes */\nstatic const unsigned char packet_{number}[{d.Length}] = {{\n");
        for (int o = 0; o < d.Length; o += 12)
        {
            sb.Append("    ");
            for (int i = o; i < Math.Min(o + 12, d.Length); i++) sb.Append($"0x{d[i]:x2}{(i < d.Length - 1 ? ", " : "")}");
            sb.Append('\n');
        }
        return sb.Append("};\n").ToString();
    }

    private static string FieldsText(IEnumerable<PacketField> fields, int depth = 0)
    {
        var sb = new StringBuilder();
        foreach (var f in fields)
        {
            sb.Append(new string(' ', depth * 4)).Append(f.Display).Append('\n');
            sb.Append(FieldsText(f.Children, depth + 1));
        }
        return sb.ToString();
    }

    // ---------------------------------------------------------------------------------------

    private void SavePcap()
    {
        var path = AskPcapPath?.Invoke($"IPTraffic_{Environment.MachineName}_{DateTime.Now:yyyyMMdd_HHmmss}.pcap");
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            PcapWriter.Write(path, Packets.Select(p => p.Packet).ToList());
            StatusText = $"Saved {Packets.Count:N0} packets to {path}";
        }
        catch (Exception ex)
        {
            ShowError?.Invoke("Could not save the .pcap file: " + ex.Message);
        }
    }

    private static void CopyToClipboard(string text)
    {
        if (string.IsNullOrEmpty(text)) return;
        try { Clipboard.SetText(text); } catch { /* clipboard busy */ }
    }
}

/// <summary>One row of the packet list. Decoding happens lazily (only for rows that are displayed).</summary>
public sealed class PacketRow(CapturedPacket packet, SecurityAnalyzer security)
{
    private DecodedPacket? _decoded;

    public CapturedPacket Packet { get; } = packet;
    private DecodedPacket Decoded => _decoded ??= PacketDecoder.Decode(Packet, security);

    public long Number => Packet.Number;
    public string Time => Packet.Timestamp.ToString("HH:mm:ss.fff");
    public string Direction => Packet.Outbound ? "↑ out" : "↓ in";
    public string Source => Endpoint(true);
    public string Destination => Endpoint(false);
    public string Protocol => Decoded.Protocol;
    public int Length => Packet.OriginalLength;
    public int PayloadLength => Decoded.PayloadLength;
    public string Info => Decoded.Info;
    public string Encryption => Decoded.Encryption;
    public bool IsEncrypted => Decoded.Encryption.Length > 0 && !Decoded.Encryption.StartsWith('⚠');
    public bool IsCleartext => Decoded.Encryption.StartsWith('⚠');

    private string Endpoint(bool source)
    {
        var c = Packet.Conversation;
        bool local = source == Packet.Outbound;
        return local ? TrafficKey.FormatEndpoint(c.LocalAddress, c.LocalPort) : TrafficKey.FormatEndpoint(c.RemoteAddress, c.RemotePort);
    }
}

/// <summary>Tree node wrapper around <see cref="PacketField"/> for the TreeView.</summary>
public sealed class FieldNode : ObservableObject
{
    private bool _isExpanded, _isSelected;
    private List<FieldNode>? _children;

    public FieldNode(PacketField field, FieldNode? parent)
    {
        Field = field;
        Parent = parent;
    }

    public PacketField Field { get; }
    public FieldNode? Parent { get; }
    public string Name => Field.Name;
    public string Value => Field.Value;
    public FieldKind Kind => Field.Kind;
    public string Bytes => Field.Length > 0 ? $"[{Field.Offset}..{Field.Offset + Field.Length - 1}]" : "";
    public List<FieldNode> Children => _children ??= Field.Children.Select(c => new FieldNode(c, this)).ToList();

    public bool IsExpanded { get => _isExpanded; set => Set(ref _isExpanded, value); }
    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }
}

/// <summary>One line of the hex dump: offset, bytes (hex/binary/octal/decimal) and characters, with a highlighted range.</summary>
public sealed class HexLine : ObservableObject
{
    private readonly byte[] _data;
    private readonly string _mode;
    private readonly char[]? _chars;
    private string _bytesPre = "", _bytesSel = "", _bytesPost = "", _charsPre = "", _charsSel = "", _charsPost = "";

    public HexLine(byte[] data, int offset, int count, string mode, char[]? chars)
    {
        _data = data;
        Offset = offset;
        Count = count;
        _mode = mode;
        _chars = chars;
        OffsetText = offset.ToString("X4");
        SetHighlight(-1, -1);
    }

    public int Offset { get; }
    public int Count { get; }
    public string OffsetText { get; }

    public string BytesPre { get => _bytesPre; private set => Set(ref _bytesPre, value); }
    public string BytesSel { get => _bytesSel; private set => Set(ref _bytesSel, value); }
    public string BytesPost { get => _bytesPost; private set => Set(ref _bytesPost, value); }
    public string CharsPre { get => _charsPre; private set => Set(ref _charsPre, value); }
    public string CharsSel { get => _charsSel; private set => Set(ref _charsSel, value); }
    public string CharsPost { get => _charsPost; private set => Set(ref _charsPost, value); }

    public void SetHighlight(int start, int end)
    {
        int i0 = start < 0 ? Count : Math.Clamp(start - Offset, 0, Count);
        int i1 = start < 0 ? Count : Math.Clamp(end - Offset, 0, Count);
        if (i1 < i0) i1 = i0;
        BytesPre = FormatBytes(0, i0);
        BytesSel = FormatBytes(i0, i1);
        BytesPost = FormatBytes(i1, Count) + Padding();
        CharsPre = FormatChars(0, i0);
        CharsSel = FormatChars(i0, i1);
        CharsPost = FormatChars(i1, Count);
    }

    private int PerLine => _mode == "Binary" ? 8 : 16;

    private string FormatByte(byte b) => _mode switch
    {
        "Binary" => Convert.ToString(b, 2).PadLeft(8, '0'),
        "Octal" => Convert.ToString(b, 8).PadLeft(3, '0'),
        "Decimal" => b.ToString().PadLeft(3),
        _ => b.ToString("X2")
    };

    private int CellWidth => _mode switch { "Binary" => 9, "Octal" or "Decimal" => 4, _ => 3 };

    private string FormatBytes(int from, int to)
    {
        var sb = new StringBuilder((to - from) * 4);
        for (int i = from; i < to; i++)
        {
            sb.Append(FormatByte(_data[Offset + i])).Append(' ');
            if (i == PerLine / 2 - 1) sb.Append(' ');
        }
        return sb.ToString();
    }

    /// <summary>Pads short last lines so the character column stays aligned.</summary>
    private string Padding()
    {
        int missing = PerLine - Count;
        if (missing <= 0) return "";
        int extra = Count <= PerLine / 2 - 1 ? 1 : 0;
        return new string(' ', missing * CellWidth + extra);
    }

    private string FormatChars(int from, int to)
    {
        if (_chars == null) return "";
        var sb = new StringBuilder(to - from);
        for (int i = from; i < to; i++) sb.Append(_chars[_data[Offset + i]]);
        return sb.ToString();
    }

    public override string ToString() => $"{OffsetText}  {BytesPre}{BytesSel}{BytesPost} {CharsPre}{CharsSel}{CharsPost}";
}

/// <summary>
/// The set of conversations shown in the inspector. ETW may report a socket's local address as 0.0.0.0 / ::
/// (unbound UDP), while packets carry the interface address: such keys match any local address.
/// </summary>
public sealed class ConversationScope
{
    private readonly HashSet<ConversationKey> _exact = [];
    private readonly HashSet<(string, int, System.Net.IPAddress, int)> _anyLocal = [];

    public ConversationScope(IEnumerable<ConversationKey> keys)
    {
        foreach (var k in keys) Add(k);
    }

    public bool Add(ConversationKey key)
    {
        if (!_exact.Add(key)) return false;
        if (key.LocalAddress.Equals(System.Net.IPAddress.Any) || key.LocalAddress.Equals(System.Net.IPAddress.IPv6Any))
            _anyLocal.Add((key.Protocol, key.LocalPort, key.RemoteAddress, key.RemotePort));
        return true;
    }

    public bool Contains(ConversationKey key) =>
        _exact.Contains(key) ||
        (_anyLocal.Count > 0 && _anyLocal.Contains((key.Protocol, key.LocalPort, key.RemoteAddress, key.RemotePort)));

    public bool SetEquals(IEnumerable<ConversationKey> keys) => _exact.SetEquals(keys);
}
