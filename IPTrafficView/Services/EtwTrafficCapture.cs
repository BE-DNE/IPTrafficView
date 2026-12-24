using System.Net;
using IPTrafficView.Models;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace IPTrafficView.Services;

/// <summary>
/// Captures per-process TCP/UDP (IPv4 + IPv6) traffic with the Windows kernel ETW
/// "NetworkTCPIP" provider. Every send/receive event carries the owning PID, local and
/// remote address/port and the payload size. Requires administrator rights.
/// </summary>
public sealed class EtwTrafficCapture : IDisposable
{
    private const string SessionName = "IPTrafficView-Kernel-Network";

    private readonly TrafficStore _store;
    private readonly ProcessNameCache _names;
    private TraceEventSession? _session;
    private Thread? _thread;

    public EtwTrafficCapture(TrafficStore store, ProcessNameCache names)
    {
        _store = store;
        _names = names;
    }

    /// <summary>Raised (on a background thread) when the trace stops unexpectedly.</summary>
    public event Action<string>? Error;

    public static bool IsElevated => TraceEventSession.IsElevated() == true;

    public void Start()
    {
        if (_session != null) return;
        if (!IsElevated)
            throw new UnauthorizedAccessException("Capturing network traffic requires administrator rights. Restart IPTrafficView as administrator.");

        // Creating a session with an existing name stops the stale session (e.g. after a crash).
        var session = new TraceEventSession(SessionName)
        {
            StopOnDispose = true,
            BufferSizeMB = 64
        };

        try
        {
            session.EnableKernelProvider(
                KernelTraceEventParser.Keywords.NetworkTCPIP |
                KernelTraceEventParser.Keywords.Process);

            var k = session.Source.Kernel;

            // In the kernel TcpIp/UdpIp events saddr/sport are the LOCAL side and daddr/dport the REMOTE side,
            // for both send and receive events.
            k.TcpIpSend += d => Record(d.ProcessID, "TCP", d.saddr, d.sport, d.daddr, d.dport, d.size, true);
            k.TcpIpRecv += d => Record(d.ProcessID, "TCP", d.saddr, d.sport, d.daddr, d.dport, d.size, false);
            k.TcpIpSendIPV6 += d => Record(d.ProcessID, "TCP", d.saddr, d.sport, d.daddr, d.dport, d.size, true);
            k.TcpIpRecvIPV6 += d => Record(d.ProcessID, "TCP", d.saddr, d.sport, d.daddr, d.dport, d.size, false);
            k.UdpIpSend += d => Record(d.ProcessID, "UDP", d.saddr, d.sport, d.daddr, d.dport, d.size, true);
            k.UdpIpRecv += d => Record(d.ProcessID, "UDP", d.saddr, d.sport, d.daddr, d.dport, d.size, false);
            k.UdpIpSendIPV6 += d => Record(d.ProcessID, "UDP", d.saddr, d.sport, d.daddr, d.dport, d.size, true);
            k.UdpIpRecvIPV6 += d => Record(d.ProcessID, "UDP", d.saddr, d.sport, d.daddr, d.dport, d.size, false);

            k.ProcessStart += d => _names.Set(d.ProcessID, d.ProcessName);
            k.ProcessDCStart += d => _names.Set(d.ProcessID, d.ProcessName);
        }
        catch
        {
            session.Dispose();
            throw;
        }

        _session = session;
        _thread = new Thread(() =>
        {
            try
            {
                session.Source.Process(); // blocks until the session is stopped
            }
            catch (Exception ex)
            {
                if (_session != null) Error?.Invoke("ETW capture stopped: " + ex.Message);
            }
        })
        {
            IsBackground = true,
            Name = "IPTrafficView ETW"
        };
        _thread.Start();
    }

    private void Record(int pid, string protocol, IPAddress local, int localPort, IPAddress remote, int remotePort, int size, bool outbound)
    {
        var key = new TrafficKey(pid, protocol,
            TrafficKey.Normalize(local), localPort,
            TrafficKey.Normalize(remote), remotePort);
        _store.Record(key, size, outbound);
    }

    public void Stop()
    {
        var session = _session;
        _session = null;
        if (session == null) return;
        try { session.Stop(); } catch { /* already stopped */ }
        session.Dispose();
        _thread?.Join(TimeSpan.FromSeconds(3));
        _thread = null;
    }

    public void Dispose() => Stop();
}
