using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace IPTrafficView.Services;

public enum ScheduleMode
{
    Daily,
    Once
}

/// <summary>Unattended start/stop schedule, e.g. capture every night 22:00 → 06:00 on a server.</summary>
public sealed class ScheduleSettings
{
    public bool Enabled { get; set; }
    public ScheduleMode Mode { get; set; } = ScheduleMode.Daily;

    /// <summary>Daily start time "HH:mm". If later than <see cref="DailyStop"/>, the window runs past midnight.</summary>
    public string DailyStart { get; set; } = "22:00";
    public string DailyStop { get; set; } = "06:00";

    /// <summary>Days on which the daily window <b>starts</b>.</summary>
    public List<DayOfWeek> Days { get; set; } = Enum.GetValues<DayOfWeek>().ToList();

    public DateTime OnceStart { get; set; } = DateTime.Today.AddHours(22);
    public DateTime OnceStop { get; set; } = DateTime.Today.AddDays(1).AddHours(6);

    public bool ClearOnStart { get; set; } = true;
    public bool AutoExportOnStop { get; set; } = true;
    public string ExportFolder { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "IPTrafficView");

    public ScheduleSettings Clone()
    {
        var c = (ScheduleSettings)MemberwiseClone();
        c.Days = [.. Days];
        return c;
    }
}

public sealed class AppSettings
{
    public bool ResolveHostNames { get; set; } = true;
    public bool CaptureOtherProtocols { get; set; } = true;
    public bool SortByTraffic { get; set; } = true;

    /// <summary>Keep packet headers and contents for the packet inspector (raw socket, IPv4).</summary>
    public bool CapturePacketContents { get; set; } = true;

    /// <summary>Packet buffer limits: the oldest packets are dropped first.</summary>
    public int PacketBufferPackets { get; set; } = 50_000;
    public int PacketBufferMB { get; set; } = 256;

    public string HexByteMode { get; set; } = "Hex";
    public string HexCharMode { get; set; } = "ASCII";
    public double Zoom { get; set; } = 1.0;
    public string LastExportFolder { get; set; } = "";

    public double? WindowLeft { get; set; }
    public double? WindowTop { get; set; }
    public double? WindowWidth { get; set; }
    public double? WindowHeight { get; set; }
    public bool WindowMaximized { get; set; }

    public ScheduleSettings Schedule { get; set; } = new();

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string Folder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IPTrafficView");

    private static string FilePath => Path.Combine(Folder, "settings.json");

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), JsonOptions) ?? new AppSettings();
        }
        catch
        {
            // Corrupt settings: fall back to defaults.
        }
        return new AppSettings();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Folder);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this, JsonOptions));
        }
        catch
        {
            // Settings are a convenience; never crash on save.
        }
    }
}
