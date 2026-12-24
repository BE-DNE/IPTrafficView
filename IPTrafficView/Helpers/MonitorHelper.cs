using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;

namespace IPTrafficView.Helpers;

/// <summary>
/// Keeps a window inside the work area of the monitor it is on. Used when the window is
/// dragged from a high-resolution/high-DPI monitor onto a smaller one (or restored onto
/// a monitor that is no longer connected), so it never ends up larger than or off the screen.
/// </summary>
public static class MonitorHelper
{
    private const uint MONITOR_DEFAULTTONEAREST = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MONITORINFO
    {
        public int cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MONITORINFO info);

    /// <summary>Work area of the window's current monitor, in WPF device-independent units.</summary>
    public static Rect? GetWorkAreaDip(Window window)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return null;

        var monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        var info = new MONITORINFO { cbSize = Marshal.SizeOf<MONITORINFO>() };
        if (monitor == IntPtr.Zero || !GetMonitorInfo(monitor, ref info)) return null;

        // WPF expresses Left/Top/Width/Height in DIPs relative to the window's *current* DPI.
        var dpi = VisualTreeHelper.GetDpi(window);
        return new Rect(
            info.rcWork.Left / dpi.DpiScaleX,
            info.rcWork.Top / dpi.DpiScaleY,
            (info.rcWork.Right - info.rcWork.Left) / dpi.DpiScaleX,
            (info.rcWork.Bottom - info.rcWork.Top) / dpi.DpiScaleY);
    }

    public static void EnsureFitsOnMonitor(Window window)
    {
        if (window.WindowState != WindowState.Normal) return;
        if (GetWorkAreaDip(window) is not Rect work) return;

        double width = Math.Min(window.ActualWidth > 0 ? window.ActualWidth : window.Width, work.Width);
        double height = Math.Min(window.ActualHeight > 0 ? window.ActualHeight : window.Height, work.Height);
        width = Math.Max(width, Math.Min(window.MinWidth, work.Width));
        height = Math.Max(height, Math.Min(window.MinHeight, work.Height));

        double left = Math.Clamp(window.Left, work.Left, Math.Max(work.Left, work.Right - width));
        double top = Math.Clamp(window.Top, work.Top, Math.Max(work.Top, work.Bottom - height));

        if (Math.Abs(width - window.Width) > 0.5 || double.IsNaN(window.Width)) window.Width = width;
        if (Math.Abs(height - window.Height) > 0.5 || double.IsNaN(window.Height)) window.Height = height;
        if (Math.Abs(left - window.Left) > 0.5) window.Left = left;
        if (Math.Abs(top - window.Top) > 0.5) window.Top = top;
    }
}
