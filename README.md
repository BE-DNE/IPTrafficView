# IPTrafficView

WPF app (.NET 11, C#) that shows TCP/UDP traffic between local and remote endpoints on this Windows machine, grouped **per process (PID)**.

## Features

| Requirement | How it works |
|---|---|
| Per-process capture | Kernel ETW provider `NetworkTCPIP` (via `Microsoft.Diagnostics.Tracing.TraceEvent`). Every send/receive event includes PID, local/remote address and port, and size. Covers IPv4 and IPv6. |
| Other protocols | Optional raw socket (`SIO_RCVALL`) for IPv4 ICMP, IGMP, GRE, ESP and so on. Windows does not link this traffic to a process, so it appears under **Raw IP (unattributed)**. |
| Hostnames | Asynchronous, cached reverse DNS lookups. A remote endpoint appears as `hostname:443` when a PTR record exists, otherwise as `52.123.200.37:443`. |
| Tree view | Process (name + PID) → protocol (TCP / UDP / ICMP …) → endpoint (`local:port → remote:port`). Each level shows total bytes, bytes sent and received, and packets. |
| Details grid | Lists every connection under the selected tree node. Click a column header to sort it. Ctrl+C copies the rows. |
| Filters | Endpoint (IP, hostname or `:port`), protocol (All/TCP/UDP/Other), PID (exact match) or part of a process name. Right-click a tree node to filter on its PID or remote address. |
| Start / Stop / Clear | Toolbar, or F5 / F6. |
| Excel export | Ctrl+E. Writes Summary, Processes and Connections sheets (ClosedXML). The export applies the current filter. |
| Scheduling | **Schedule…**: a daily time window (an overnight window such as 22:00 → 06:00 works), with weekday selection, or a single run. Optionally clears data when the capture starts and exports to a folder when it stops. Settings are saved in `%LOCALAPPDATA%\IPTrafficView\settings.json`. |
| Multi-monitor / DPI | Per-Monitor V2 DPI awareness (`app.manifest`): WPF rescales when you move the window between monitors. On a DPI change, or when a saved position is restored, the window is clamped to the target monitor's work area. Extra user zoom: Ctrl +/-, Ctrl+mouse wheel, or the toolbar. |

## Requirements

* Windows 10/11 or Windows Server 2016+
* **Administrator rights.** The manifest requests elevation, because kernel ETW and raw sockets need it. To debug from Visual Studio, start Visual Studio as administrator.

## Build

```
dotnet build IPTrafficView.slnx -c Release
```
Or open `IPTrafficView.slnx` in Visual Studio.

## Unattended use on a server (Windows Task Scheduler)

The in-app schedule works only while the app is running in a logged-on session. On a server without anyone logged on, create a Task Scheduler task with **Run with highest privileges**:

```
IPTrafficView.exe --start --duration 480 --export D:\Captures --exit
```

| Option | Meaning |
|---|---|
| `--start` | Start capturing immediately |
| `--duration <min>` | Stop after N minutes |
| `--export <folder>` | Export an .xlsx file to this folder when the capture stops |
| `--exit` | Close the app after the export (requires `--start` and `--duration`) |
| `--minimized` | Start minimized |

## Notes

* "Packets" are ETW send/receive events. TCP segment offload and coalescing mean one event can cover several wire packets. Byte counts are the payload sizes that ETW reports.
* Traffic from kernel components (SMB, http.sys, etc.) appears under **System (PID 4)**.
* Errors are logged to `%LOCALAPPDATA%\IPTrafficView\error.log`.
