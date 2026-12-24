using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using IPTrafficView.Services;
using Microsoft.Win32;

namespace IPTrafficView.Views;

public partial class ScheduleWindow : Window
{
    private readonly ScheduleSettings _settings;
    private readonly Dictionary<DayOfWeek, CheckBox> _dayBoxes = [];

    public ScheduleWindow(ScheduleSettings settings)
    {
        InitializeComponent();
        _settings = settings;

        // Days in the order of the current culture (e.g. Monday first in Europe).
        var first = CultureInfo.CurrentCulture.DateTimeFormat.FirstDayOfWeek;
        for (int i = 0; i < 7; i++)
        {
            var day = (DayOfWeek)(((int)first + i) % 7);
            var box = new CheckBox
            {
                Content = CultureInfo.CurrentCulture.DateTimeFormat.GetAbbreviatedDayName(day),
                Margin = new Thickness(0, 0, 10, 0),
                IsChecked = settings.Days.Contains(day)
            };
            _dayBoxes[day] = box;
            DaysPanel.Children.Add(box);
        }

        EnabledBox.IsChecked = settings.Enabled;
        DailyRadio.IsChecked = settings.Mode == ScheduleMode.Daily;
        OnceRadio.IsChecked = settings.Mode == ScheduleMode.Once;
        DailyStartBox.Text = settings.DailyStart;
        DailyStopBox.Text = settings.DailyStop;
        OnceStartDate.SelectedDate = settings.OnceStart.Date;
        OnceStartTime.Text = settings.OnceStart.ToString("HH:mm");
        OnceStopDate.SelectedDate = settings.OnceStop.Date;
        OnceStopTime.Text = settings.OnceStop.ToString("HH:mm");
        ClearOnStartBox.IsChecked = settings.ClearOnStart;
        AutoExportBox.IsChecked = settings.AutoExportOnStop;
        FolderBox.Text = settings.ExportFolder;
    }

    public ScheduleSettings? Result { get; private set; }

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog
        {
            Title = "Folder for automatic Excel exports",
            InitialDirectory = Directory.Exists(FolderBox.Text) ? FolderBox.Text : ""
        };
        if (dlg.ShowDialog(this) == true) FolderBox.Text = dlg.FolderName;
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        var s = _settings.Clone();
        s.Enabled = EnabledBox.IsChecked == true;
        s.Mode = OnceRadio.IsChecked == true ? ScheduleMode.Once : ScheduleMode.Daily;
        s.ClearOnStart = ClearOnStartBox.IsChecked == true;
        s.AutoExportOnStop = AutoExportBox.IsChecked == true;
        s.ExportFolder = FolderBox.Text.Trim();
        s.Days = _dayBoxes.Where(kv => kv.Value.IsChecked == true).Select(kv => kv.Key).ToList();

        if (s.Enabled)
        {
            if (s.Mode == ScheduleMode.Daily)
            {
                if (!CaptureScheduler.TryParseTime(DailyStartBox.Text, out var start) ||
                    !CaptureScheduler.TryParseTime(DailyStopBox.Text, out var stop))
                {
                    Warn("Enter start and stop times as HH:mm, e.g. 22:00.");
                    return;
                }
                if (start == stop) { Warn("Start and stop time must differ."); return; }
                if (s.Days.Count == 0) { Warn("Select at least one day."); return; }
                s.DailyStart = start.ToString(@"hh\:mm");
                s.DailyStop = stop.ToString(@"hh\:mm");
            }
            else
            {
                if (OnceStartDate.SelectedDate is not DateTime sd || OnceStopDate.SelectedDate is not DateTime ed ||
                    !CaptureScheduler.TryParseTime(OnceStartTime.Text, out var st) ||
                    !CaptureScheduler.TryParseTime(OnceStopTime.Text, out var et))
                {
                    Warn("Enter a start and stop date and time (HH:mm).");
                    return;
                }
                s.OnceStart = sd.Date + st;
                s.OnceStop = ed.Date + et;
                if (s.OnceStop <= s.OnceStart) { Warn("The stop moment must be after the start moment."); return; }
                if (s.OnceStop <= DateTime.Now) { Warn("The stop moment is in the past."); return; }
            }

            if (s.AutoExportOnStop && string.IsNullOrWhiteSpace(s.ExportFolder))
            {
                Warn("Choose a folder for the automatic export.");
                return;
            }
        }

        Result = s;
        DialogResult = true;
    }

    private void Warn(string message) =>
        MessageBox.Show(this, message, "Capture schedule", MessageBoxButton.OK, MessageBoxImage.Warning);
}
