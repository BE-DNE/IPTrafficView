using ClosedXML.Excel;
using IPTrafficView.Models;

namespace IPTrafficView.Services;

public sealed record ExportInfo(DateTime? CaptureStart, DateTime? CaptureStop, string FilterDescription);

/// <summary>Writes a capture to an .xlsx workbook (Summary, Processes and Connections sheets).</summary>
public static class ExcelExporter
{
    public static void Export(
        string path,
        IReadOnlyCollection<ConnectionStats> connections,
        ProcessNameCache names,
        HostNameResolver resolver,
        ExportInfo info,
        Func<TrafficKey, string>? encryption = null)
    {
        using var wb = new XLWorkbook();

        // --- Summary -------------------------------------------------------------------------
        var summary = wb.Worksheets.Add("Summary");
        var rows = new (string, object?)[]
        {
            ("Machine", Environment.MachineName),
            ("Exported", DateTime.Now),
            ("Capture start", info.CaptureStart),
            ("Capture stop", info.CaptureStop),
            ("Filter", info.FilterDescription),
            ("Connections", connections.Count),
            ("Processes", connections.Select(c => c.Key.Pid).Distinct().Count()),
            ("Bytes sent", connections.Sum(c => c.BytesSent)),
            ("Bytes received", connections.Sum(c => c.BytesReceived)),
            ("Packets", connections.Sum(c => c.TotalPackets)),
        };
        summary.Cell(1, 1).Value = "IPTrafficView capture";
        summary.Cell(1, 1).Style.Font.Bold = true;
        summary.Cell(1, 1).Style.Font.FontSize = 14;
        for (int i = 0; i < rows.Length; i++)
        {
            summary.Cell(i + 3, 1).Value = rows[i].Item1;
            summary.Cell(i + 3, 1).Style.Font.Bold = true;
            var cell = summary.Cell(i + 3, 2);
            switch (rows[i].Item2)
            {
                case DateTime dt: cell.Value = dt; cell.Style.DateFormat.Format = "yyyy-mm-dd hh:mm:ss"; break;
                case long l: cell.Value = l; cell.Style.NumberFormat.Format = "#,##0"; break;
                case int n: cell.Value = n; break;
                case string s: cell.Value = s; break;
                default: cell.Value = ""; break;
            }
        }
        summary.Columns().AdjustToContents();

        // --- Processes -----------------------------------------------------------------------
        var processes = connections
            .GroupBy(c => c.Key.Pid)
            .Select(g => new
            {
                PID = g.Key,
                Process = names.Get(g.Key),
                Protocols = string.Join(", ", g.Select(c => c.Key.Protocol).Distinct().Order()),
                Connections = g.Count(),
                BytesSent = g.Sum(c => c.BytesSent),
                BytesReceived = g.Sum(c => c.BytesReceived),
                TotalBytes = g.Sum(c => c.TotalBytes),
                PacketsSent = g.Sum(c => c.PacketsSent),
                PacketsReceived = g.Sum(c => c.PacketsReceived),
                FirstSeen = g.Min(c => c.FirstSeen),
                LastSeen = g.Max(c => c.LastSeen)
            })
            .OrderByDescending(p => p.TotalBytes)
            .ToList();
        var wsProc = wb.Worksheets.Add("Processes");
        if (processes.Count > 0)
        {
            wsProc.Cell(1, 1).InsertTable(processes, "Processes", true);
            FormatSheet(wsProc, numberColumns: [5, 6, 7, 8, 9], dateColumns: [10, 11]);
        }

        // --- Connections ---------------------------------------------------------------------
        var conns = connections
            .OrderBy(c => names.Get(c.Key.Pid), StringComparer.OrdinalIgnoreCase)
            .ThenBy(c => c.Key.Pid)
            .ThenBy(c => c.Key.Protocol)
            .ThenByDescending(c => c.TotalBytes)
            .Select(c => new
            {
                PID = c.Key.Pid,
                Process = names.Get(c.Key.Pid),
                Protocol = c.Key.Protocol,
                LocalAddress = c.Key.LocalAddress.ToString(),
                LocalPort = c.Key.LocalPort,
                RemoteAddress = c.Key.RemoteAddress.ToString(),
                RemoteHost = resolver.TryGet(c.Key.RemoteAddress) ?? "",
                RemotePort = c.Key.RemotePort,
                RemoteEndpoint = TrafficKey.FormatEndpoint(c.Key.RemoteAddress, c.Key.RemotePort, resolver.TryGet(c.Key.RemoteAddress)),
                BytesSent = c.BytesSent,
                BytesReceived = c.BytesReceived,
                TotalBytes = c.TotalBytes,
                PacketsSent = c.PacketsSent,
                PacketsReceived = c.PacketsReceived,
                FirstSeen = c.FirstSeen,
                LastSeen = c.LastSeen,
                Encryption = encryption?.Invoke(c.Key) ?? ""
            })
            .ToList();
        var wsConn = wb.Worksheets.Add("Connections");
        if (conns.Count > 0)
        {
            wsConn.Cell(1, 1).InsertTable(conns, "Connections", true);
            FormatSheet(wsConn, numberColumns: [10, 11, 12, 13, 14], dateColumns: [15, 16]);
        }

        wb.SaveAs(path);
    }

    private static void FormatSheet(IXLWorksheet ws, int[] numberColumns, int[] dateColumns)
    {
        foreach (var c in numberColumns) ws.Column(c).Style.NumberFormat.Format = "#,##0";
        foreach (var c in dateColumns) ws.Column(c).Style.DateFormat.Format = "yyyy-mm-dd hh:mm:ss";
        ws.SheetView.FreezeRows(1);
        ws.Columns().AdjustToContents(1, 200);
    }
}
