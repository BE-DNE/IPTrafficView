using System.Text;

namespace IPTrafficView.Decoding;

/// <summary>Renders a <see cref="HeaderDiagram"/> as the classic RFC ASCII-art bit diagram.</summary>
public static class DiagramText
{
    private const string Ruler =
        " 0                   1                   2                   3\n" +
        " 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1\n";
    private const string Border = "+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+";

    /// <summary>A cell piece within one 32-bit row: start column (bit) and width (bits).</summary>
    public readonly record struct Segment(int Row, int Column, int Width, int RowSpan, DiagramCell Cell, bool First);

    /// <summary>
    /// Lays the cells out in 32-bit rows. Cells longer than 4 rows are shortened (marked "…") so
    /// options and payloads don't produce huge diagrams.
    /// </summary>
    public static List<Segment> Layout(HeaderDiagram diagram)
    {
        var result = new List<Segment>();
        int shift = 0;
        foreach (var cell in diagram.Cells.OrderBy(c => c.BitOffset))
        {
            int start = cell.BitOffset - shift;
            int len = cell.BitLength;
            if (len > 128)
            {
                int shown = 128 - start % 32;
                shift += len - shown;
                len = shown;
            }
            bool first = true;
            while (len > 0)
            {
                int row = start / 32, col = start % 32;
                if (col == 0 && len >= 64)
                {
                    int rows = len / 32;
                    result.Add(new Segment(row, 0, 32, rows, cell, first));
                    start += rows * 32;
                    len -= rows * 32;
                }
                else
                {
                    int w = Math.Min(len, 32 - col);
                    result.Add(new Segment(row, col, w, 1, cell, first));
                    start += w;
                    len -= w;
                }
                first = false;
            }
        }
        return result;
    }

    public static string Render(HeaderDiagram diagram)
    {
        var sb = new StringBuilder();
        sb.Append(diagram.Title).Append('\n').Append(Ruler).Append(Border).Append('\n');
        var segments = Layout(diagram);
        if (segments.Count == 0) return sb.ToString();
        int rows = segments.Max(s => s.Row + s.RowSpan);

        for (int row = 0; row < rows; row++)
        {
            var inRow = segments.Where(s => s.Row <= row && row < s.Row + s.RowSpan).OrderBy(s => s.Column).ToList();
            var top = segments.Where(s => s.Row == row).ToList();
            var line1 = new StringBuilder("|");
            var line2 = new StringBuilder("|");
            int col = 0;
            foreach (var s in inRow)
            {
                if (s.Column > col)
                {
                    int gap = s.Column - col;
                    line1.Append(new string(' ', gap * 2 - 1)).Append('|');
                    line2.Append(new string(' ', gap * 2 - 1)).Append('|');
                }
                int width = s.Width * 2 - 1;
                bool firstRowOfSpan = s.Row == row;
                string label = firstRowOfSpan ? (s.First ? s.Cell.Label : s.Cell.Label + " (cont.)") : "";
                string value = firstRowOfSpan ? s.Cell.Value : "";
                line1.Append(Center(label, width)).Append('|');
                line2.Append(Center(value, width)).Append('|');
                col = s.Column + s.Width;
            }
            if (col < 32)
            {
                line1.Append(new string(' ', (32 - col) * 2 - 1)).Append('|');
                line2.Append(new string(' ', (32 - col) * 2 - 1)).Append('|');
            }
            sb.Append(line1).Append('\n').Append(line2).Append('\n');

            // Separator under the row: closed for cells that end here, open for multi-row cells that continue.
            var sep = new StringBuilder(Border);
            foreach (var s in inRow.Where(s => row < s.Row + s.RowSpan - 1))
                for (int i = s.Column * 2 + 1; i < (s.Column + s.Width) * 2; i++) sep[i] = ' ';
            sb.Append(sep).Append('\n');
        }
        return sb.ToString();
    }

    private static string Center(string text, int width)
    {
        if (width <= 0) return "";
        if (text.Length > width) text = width >= 2 ? text[..(width - 1)] + "…" : text[..width];
        int left = (width - text.Length) / 2;
        return new string(' ', left) + text + new string(' ', width - text.Length - left);
    }
}
