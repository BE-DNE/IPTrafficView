using System.Collections.Concurrent;
using System.Diagnostics;
using IPTrafficView.Models;

namespace IPTrafficView.Services;

/// <summary>
/// Maps PIDs to process names. Names are fed by ETW process start events (so short-lived
/// processes keep their name) and otherwise looked up on demand.
/// </summary>
public sealed class ProcessNameCache
{
    private readonly ConcurrentDictionary<int, string> _names = new();

    public void Set(int pid, string? name)
    {
        if (pid > 4 && !string.IsNullOrWhiteSpace(name))
            _names[pid] = name;
    }

    public string Get(int pid) => pid switch
    {
        TrafficKey.UnattributedPid => "Raw IP (unattributed)",
        0 => "System Idle Process",
        4 => "System",
        _ => _names.GetOrAdd(pid, Lookup)
    };

    private static string Lookup(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch
        {
            return "<exited>";
        }
    }
}
