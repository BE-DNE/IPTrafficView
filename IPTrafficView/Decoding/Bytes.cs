using System.Buffers.Binary;
using System.Text;

namespace IPTrafficView.Decoding;

/// <summary>Bounds-checked big-endian (network order) helpers.</summary>
internal static class Bytes
{
    public static bool Has(byte[] d, int offset, int length) => offset >= 0 && length >= 0 && offset + length <= d.Length;

    public static byte U8(byte[] d, int o) => o < d.Length ? d[o] : (byte)0;
    public static ushort U16(byte[] d, int o) => Has(d, o, 2) ? BinaryPrimitives.ReadUInt16BigEndian(d.AsSpan(o)) : (ushort)0;
    public static int U24(byte[] d, int o) => Has(d, o, 3) ? (d[o] << 16) | (d[o + 1] << 8) | d[o + 2] : 0;
    public static uint U32(byte[] d, int o) => Has(d, o, 4) ? BinaryPrimitives.ReadUInt32BigEndian(d.AsSpan(o)) : 0;
    public static ulong U64(byte[] d, int o) => Has(d, o, 8) ? BinaryPrimitives.ReadUInt64BigEndian(d.AsSpan(o)) : 0;
    public static uint U32LE(byte[] d, int o) => Has(d, o, 4) ? BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(o)) : 0;
    public static ushort U16LE(byte[] d, int o) => Has(d, o, 2) ? BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(o)) : (ushort)0;
    public static ulong U64LE(byte[] d, int o) => Has(d, o, 8) ? BinaryPrimitives.ReadUInt64LittleEndian(d.AsSpan(o)) : 0;

    /// <summary>Hex string of up to <paramref name="max"/> bytes, with "…" when cut.</summary>
    public static string Hex(byte[] d, int offset, int length, int max = 32)
    {
        if (offset < 0 || offset >= d.Length || length <= 0) return "";
        length = Math.Min(length, d.Length - offset);
        int n = Math.Min(length, max);
        var s = Convert.ToHexString(d, offset, n).ToLowerInvariant();
        return n < length ? s + "…" : s;
    }

    /// <summary>Printable ASCII; other bytes as '.'.</summary>
    public static string Ascii(byte[] d, int offset, int length)
    {
        if (offset < 0 || offset >= d.Length || length <= 0) return "";
        length = Math.Min(length, d.Length - offset);
        var sb = new StringBuilder(length);
        for (int i = 0; i < length; i++)
        {
            byte b = d[offset + i];
            sb.Append(b is >= 0x20 and < 0x7F ? (char)b : '.');
        }
        return sb.ToString();
    }

    public static string Latin1(byte[] d, int offset, int length)
    {
        if (offset < 0 || offset >= d.Length || length <= 0) return "";
        length = Math.Min(length, d.Length - offset);
        return Encoding.Latin1.GetString(d, offset, length);
    }

    /// <summary>True when (almost) all bytes are printable text, e.g. to detect cleartext protocols.</summary>
    public static bool LooksLikeText(byte[] d, int offset, int length, int sample = 64)
    {
        if (length <= 0 || !Has(d, offset, 1)) return false;
        int n = Math.Min(Math.Min(length, sample), d.Length - offset);
        int printable = 0;
        for (int i = 0; i < n; i++)
        {
            byte b = d[offset + i];
            if (b is >= 0x20 and < 0x7F or (byte)'\r' or (byte)'\n' or (byte)'\t') printable++;
        }
        return printable >= n * 0.95;
    }

    public static bool StartsWith(byte[] d, int offset, int length, string ascii)
    {
        if (length < ascii.Length || !Has(d, offset, ascii.Length)) return false;
        for (int i = 0; i < ascii.Length; i++)
            if (d[offset + i] != (byte)ascii[i]) return false;
        return true;
    }

    public static string Flag(bool set, string name) => set ? name : "";

    public static string Bits(uint value, int bits)
    {
        var sb = new StringBuilder(bits);
        for (int i = bits - 1; i >= 0; i--) sb.Append(((value >> i) & 1) != 0 ? '1' : '0');
        return sb.ToString();
    }
}
