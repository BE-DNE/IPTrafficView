using System.Globalization;

namespace IPTrafficView.Services;

public enum ScheduleAction
{
    None,
    Start,
    Stop
}

/// <summary>
/// Decides when a scheduled capture starts and stops. Acts on transitions only, so a user
/// can still stop/start manually inside a scheduled window without being overridden.
/// </summary>
public sealed class CaptureScheduler
{
    private static readonly string[] TimeFormats = [@"h\:mm", @"hh\:mm", @"h\:mm\:ss", @"hh\:mm\:ss"];

    private ScheduleSettings _settings = new();
    private bool? _previousActive;

    public ScheduleSettings Settings
    {
        get => _settings;
        set
        {
            _settings = value;
            _previousActive = null; // re-evaluate from scratch
        }
    }

    public ScheduleAction Evaluate(DateTime now, bool isCapturing)
    {
        if (!_settings.Enabled)
        {
            _previousActive = null;
            return ScheduleAction.None;
        }

        bool active = IsActive(now);
        bool? previous = _previousActive;
        _previousActive = active;

        if (previous == active) return ScheduleAction.None;
        if (active && !isCapturing) return ScheduleAction.Start;
        if (!active && previous == true) return ScheduleAction.Stop;
        return ScheduleAction.None;
    }

    public bool IsActive(DateTime now)
    {
        if (!_settings.Enabled) return false;

        if (_settings.Mode == ScheduleMode.Once)
            return now >= _settings.OnceStart && now < _settings.OnceStop;

        if (!TryParseTime(_settings.DailyStart, out var start) || !TryParseTime(_settings.DailyStop, out var stop) || start == stop)
            return false;

        var tod = now.TimeOfDay;
        DateTime windowDay;
        if (start < stop)
        {
            if (tod < start || tod >= stop) return false;
            windowDay = now.Date;
        }
        else
        {
            // Overnight window, e.g. 22:00 → 06:00.
            if (tod >= start) windowDay = now.Date;
            else if (tod < stop) windowDay = now.Date.AddDays(-1);
            else return false;
        }
        return _settings.Days.Contains(windowDay.DayOfWeek);
    }

    /// <summary>Human readable description of the next scheduled transition.</summary>
    public string Describe(DateTime now)
    {
        if (!_settings.Enabled) return "Schedule: off";

        bool active = IsActive(now);
        // Scan ahead minute by minute (max. 8 days) for the next transition.
        var t = new DateTime(now.Year, now.Month, now.Day, now.Hour, now.Minute, 0).AddMinutes(1);
        for (int i = 0; i < 8 * 24 * 60; i++, t = t.AddMinutes(1))
        {
            if (IsActive(t) != active)
                return $"Schedule: {(active ? "stop" : "start")} {t.ToString("ddd dd/MM HH:mm", CultureInfo.CurrentCulture)}";
        }
        return active ? "Schedule: running" : "Schedule: no upcoming window";
    }

    public static bool TryParseTime(string? text, out TimeSpan time) =>
        TimeSpan.TryParseExact(text?.Trim(), TimeFormats, CultureInfo.InvariantCulture, out time) &&
        time >= TimeSpan.Zero && time < TimeSpan.FromDays(1);
}
